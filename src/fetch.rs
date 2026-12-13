// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! System information gathering.
//!
//! Uses the `sysinfo` crate and other heuristics to collect details
//! about the OS, hardware, and environment.

use crate::gpu;
use sysinfo::{Components, System};
// `Users` is only used for the non-Windows user count; on Windows the WTS-based
// `win_users` path is used instead, so importing it there would be an unused import.
#[cfg(not(target_os = "windows"))]
use sysinfo::Users;

/// Temperature unit for hardware sensor readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TempUnit {
    /// Degrees Celsius (default).
    #[default]
    #[serde(alias = "c")]
    Celsius,
    /// Degrees Fahrenheit.
    #[serde(alias = "f")]
    Fahrenheit,
}

impl TempUnit {
    /// Format a temperature measured in degrees Celsius using this unit (`"42°C"` or `"108°F"`).
    pub fn format_celsius(self, temp_c: f32) -> String {
        match self {
            Self::Celsius => format!("{temp_c:.0}°C"),
            Self::Fahrenheit => format!("{:.0}°F", temp_c * 9.0 / 5.0 + 32.0),
        }
    }
}

/// Options for controlling what system information is gathered.
///
/// This decouples the collection logic from the CLI argument parser,
/// allowing `retch-sysinfo` to be used as a standalone library.
#[derive(Debug, Default, Clone)]
pub struct CollectOptions {
    /// Show all disk mounts (long/full mode); when false, shows only the home-directory mount.
    pub long: bool,
    /// Include FUSE mounts (full mode only).
    pub full: bool,
    /// List of fields that are requested to be displayed. If None, all fields are collected.
    pub fields: Option<Vec<String>>,
    /// Optional location override for weather lookup (city, ZIP, airport code, coordinates).
    pub weather_location: Option<String>,
    /// Temperature unit for weather display.
    pub weather_unit: crate::weather::WeatherUnit,
    /// Emit per-probe timing lines to stderr (`--timing`), even if `RETCH_TIMING` is unset.
    pub timing: bool,
    /// Skip network probes (`public-ip`, `weather`).
    pub offline: bool,
    /// Skip identifying network/domain/DNS probes when redacting output (`--private`).
    pub private: bool,
    /// Temperature unit for hardware sensor readings (defaults to Celsius).
    pub temp_unit: TempUnit,
}

/// Persistent counter baselines carried across [`SystemInfo::collect_with_state`] ticks.
///
/// Reusing prior CPU, process, disk-I/O, and network-I/O snapshots across `--watch` ticks lets
/// refreshes skip the ~100–205 ms baseline-sampling wait and compute rates over the full tick
/// interval. Baselines for fields omitted from a call are cleared automatically so stale windows
/// never linger across mode changes.
#[derive(Default)]
pub struct CollectState {
    #[cfg(not(target_os = "windows"))]
    cpu_sys: Option<(System, std::time::Instant, std::time::Duration)>,
    #[cfg(target_os = "windows")]
    win_cpu: Option<((u64, u64, u64), std::time::Instant, std::time::Duration)>,
    disk_io: Option<(Vec<crate::io::IoCounters>, std::time::Instant)>,
    net_io: Option<(Vec<crate::io::IoCounters>, std::time::Instant)>,
    #[cfg(target_os = "macos")]
    mac_top: Option<crate::macos_ffi::MacTopSample>,
    #[cfg(not(target_os = "macos"))]
    top_sys: Option<(System, std::time::Instant, sysinfo::ProcessRefreshKind)>,
}

impl std::fmt::Debug for CollectState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(not(target_os = "windows"))]
        let has_cpu = self.cpu_sys.is_some();
        #[cfg(target_os = "windows")]
        let has_cpu = self.win_cpu.is_some();
        #[cfg(target_os = "macos")]
        let has_top = self.mac_top.is_some();
        #[cfg(not(target_os = "macos"))]
        let has_top = self.top_sys.is_some();
        f.debug_struct("CollectState")
            .field("has_cpu", &has_cpu)
            .field("has_disk_io", &self.disk_io.is_some())
            .field("has_net_io", &self.net_io.is_some())
            .field("has_top", &has_top)
            .finish()
    }
}

impl CollectState {
    /// Creates an empty [`CollectState`] with no cached sampling baselines.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops all cached sampling baselines (e.g. after `--watch` pause or forced full refresh).
    pub fn clear(&mut self) {
        #[cfg(not(target_os = "windows"))]
        {
            self.cpu_sys = None;
        }
        #[cfg(target_os = "windows")]
        {
            self.win_cpu = None;
        }
        self.disk_io = None;
        self.net_io = None;
        #[cfg(target_os = "macos")]
        {
            self.mac_top = None;
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.top_sys = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn has_cpu_baseline(&self) -> bool {
        #[cfg(not(target_os = "windows"))]
        {
            self.cpu_sys.is_some()
        }
        #[cfg(target_os = "windows")]
        {
            self.win_cpu.is_some()
        }
    }

    #[cfg(test)]
    pub(crate) fn has_disk_io_baseline(&self) -> bool {
        self.disk_io.is_some()
    }

    #[cfg(test)]
    pub(crate) fn has_net_io_baseline(&self) -> bool {
        self.net_io.is_some()
    }

    #[cfg(test)]
    pub(crate) fn has_top_baseline(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.mac_top.is_some()
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.top_sys.is_some()
        }
    }
}

/// Comprehensive system information data structure.
///
/// This struct holds all the metrics collected from the system,
/// ranging from OS details to hardware specs and network status.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SystemInfo {
    /// Operating system name and version.
    pub os: String,
    /// Kernel version.
    pub kernel: Option<String>,
    /// System hostname.
    pub hostname: Option<String>,
    /// CPU architecture (e.g., x86_64).
    pub arch: String,
    /// CPU model brand string.
    pub cpu: String,
    /// Total number of logical CPU cores.
    pub cpu_cores: usize,
    /// Formatted core topology string (e.g. "8C / 16T" or "6P + 4E / 16T").
    pub cpu_core_info: String,
    /// Formatted memory usage (Used / Total).
    pub memory: String,
    /// Formatted swap usage (Used / Total).
    pub swap: String,
    /// System uptime formatted as a duration.
    pub uptime: String,
    /// Number of currently running processes.
    pub processes: usize,
    /// Load average (1, 5, 15 minutes).
    pub load_avg: Option<String>,
    /// List of mounted disks with usage information.
    pub disks: Vec<String>,
    /// Hardware component temperatures.
    pub temps: Vec<String>,
    /// Network interface statistics and status.
    pub networks: Vec<crate::network::NetworkInterface>,
    /// System boot time in ISO 8601 format.
    pub boot_time: String,
    /// Battery status (currently placeholder for future feature).
    pub battery: Option<String>,
    /// Path to the current user's shell.
    pub shell: Option<String>,
    /// Name of the terminal emulator in use.
    pub terminal: Option<String>,
    /// Detected desktop environment or window manager.
    pub desktop: Option<String>,
    /// Current CPU frequency (formatted).
    pub cpu_freq: Option<String>,
    /// Number of interactive users (UID >= 1000).
    pub users: usize,
    /// List of detected GPUs with model names.
    pub gpu: Vec<String>,
    /// Installed package count summary across supported managers (e.g. `"191 (183 brew, 8 brew-cask)"`).
    pub packages: Option<String>,
    /// Name of the user running the process.
    pub current_user: Option<String>,
    /// Primary local IP address.
    pub local_ip: Option<String>,
    /// Public IP address (best effort).
    pub public_ip: Option<String>,
    /// Name of the active/default network interface.
    pub active_interface: Option<String>,
    /// Detected motherboard name and manufacturer.
    pub motherboard: Option<String>,
    /// Detected BIOS details.
    pub bios: Option<String>,
    /// List of connected display resolutions and refresh rates.
    pub displays: Vec<String>,
    /// Detected active audio driver/server and devices.
    pub audio: Option<String>,
    /// Connected Wi-Fi SSID and speed.
    pub wifi: Option<String>,
    /// Bluetooth power status.
    pub bluetooth: Option<String>,
    /// UI Theme (GTK, Qt, macOS, Windows).
    pub ui_theme: Option<String>,
    /// Icon theme (GTK/Qt).
    pub icons: Option<String>,
    /// Cursor theme (GTK/Qt).
    pub cursor: Option<String>,
    /// System Font.
    pub font: Option<String>,
    /// Terminal Font (configured in terminal emulator).
    pub terminal_font: Option<String>,
    /// Connected camera/webcam names.
    pub camera: Vec<String>,
    /// Connected gamepad/controller names.
    pub gamepad: Vec<String>,
    /// CPU cache sizes (L1d, L1i, L2, L3).
    pub cpu_cache: Option<String>,
    /// Current CPU utilization as a percentage.
    pub cpu_usage: Option<String>,
    /// Physical disk models, sizes, and types.
    pub physical_disks: Vec<String>,
    /// Vulkan API version and driver, e.g. `1.4.354 - radv [Mesa 26.1.8]`. Linux only.
    pub vulkan: Option<String>,
    /// OpenGL version string from a headless context. Linux only.
    pub opengl: Option<String>,
    /// OpenCL platform version, provider, and the device it exposes (if any). Linux only.
    pub opencl: Option<String>,
    /// Per-disk read/write throughput over the collection window. Linux, macOS, and Windows.
    pub disk_io: Vec<String>,
    /// Per-interface RX/TX throughput over the collection window. Linux, macOS, and Windows.
    pub net_io: Vec<String>,
    /// Physical memory (RAM) slot summary — type, speed, capacity.
    pub physical_memory: Option<String>,
    /// PID 1 / init system (systemd, runit, OpenRC, launchd, etc.).
    pub init_system: Option<String>,
    /// Chassis type (Desktop, Laptop, Server, etc.).
    pub chassis: Option<String>,
    /// System locale (from $LANG / $LC_ALL).
    pub locale: Option<String>,
    /// Second-stage bootloader (GRUB, systemd-boot, etc.).
    pub bootmgr: Option<String>,
    /// Default editor ($VISUAL / $EDITOR).
    pub editor: Option<String>,
    /// Current weather from wttr.in.
    pub weather: Option<String>,
    /// Active window manager name.
    pub wm: Option<String>,
    /// Configured DNS nameservers.
    pub dns: Vec<String>,
    /// Configured DNS domain name (Linux: the default-route interface's own domain; falls
    /// back to `domain`/first `search` in resolv.conf. See [`crate::network::detect_domain`]).
    pub domain: Option<String>,
    /// Per-interface DNS search domain lists (from resolvectl or resolv.conf `search`),
    /// excluding systemd routing-only (`~`-prefixed) domains.
    pub domain_search: Vec<String>,
    /// Terminal dimensions as "COLSxROWS".
    pub terminal_size: Option<String>,
    /// Mounted btrfs filesystems with label and space allocation.
    pub btrfs: Vec<String>,
    /// Imported ZFS pools with allocation and health status.
    pub zpool: Vec<String>,
    /// Active display/login manager (GDM, SDDM, LightDM, Login Window, LogonUI, …).
    pub login_manager: Option<String>,
    /// Current backlight brightness as a percentage.
    pub brightness: Option<String>,
    /// AC power adapter name and connection state.
    pub power_adapter: Option<String>,
    /// Connected keyboards; see [`crate::input`] for why a device can be
    /// deliberately absent from both this and [`Self::mouse`].
    pub keyboard: Vec<String>,
    /// Connected pointing devices (mice, touchpads, tablets).
    pub mouse: Vec<String>,
    /// TPM specification version (e.g. "2.0").
    pub tpm: Option<String>,
    /// Currently playing media track (e.g. "Artist - Title").
    pub media: Option<String>,
    /// Active media player (e.g. "Spotify (Playing)").
    pub player: Option<String>,
    /// Active window manager theme / decoration style.
    pub wm_theme: Option<String>,
    /// Active desktop background wallpaper file path or URI.
    pub wallpaper: Option<String>,
    /// Terminal emulator color scheme / theme name.
    pub terminal_theme: Option<String>,
    /// Active hypervisor, WSL, container, or sandbox environment, if any.
    pub virtualization: Option<String>,
    /// Active OS security posture indicators (Secure Boot, SELinux/AppArmor, SIP/FileVault, HVCI/BitLocker).
    pub security: Option<String>,
    /// Local date and time with timezone offset (e.g. "2026-12-03 09:11:28 -08:00").
    pub datetime: Option<String>,
    /// Top processes by CPU and memory usage (e.g. "firefox (4120) - 18.4% CPU, 1.2 GiB").
    pub top: Vec<String>,
    /// Hardware-accelerated video decode and encode codecs (Full mode).
    pub codec: Option<String>,
    /// Active OS power profile (e.g. "Balanced", "Performance", "Low Power").
    pub power_profile: Option<String>,
    /// Live GPU utilization and VRAM usage per active GPU.
    pub gpu_usage: Vec<String>,
    /// Detected Neural Processing Units (NPUs).
    pub npu: Vec<String>,
}

/// Builds the `CpuRefreshKind` for a run, or `None` when no selected field needs the
/// sysinfo CPU list at all.
///
/// The two flags inside `CpuRefreshKind` are the expensive ones, and neither is needed
/// for the `cpu` field itself: brand and core count come from the *static* CPU list,
/// which `RefreshKind::with_cpu` populates whatever refresh kind it is handed
/// (sysinfo builds it on the first refresh regardless — `unix/linux/cpu.rs` guards it
/// with `if first || refresh_kind.usage()`, and `windows/cpu.rs::init_cpus` reads
/// the brand via `GetSystemInfo` unconditionally).
///
/// Frequency is what costs: on Windows `init_cpus` calls `get_frequencies()` only when
/// `refresh_kind.frequency()` is set, and that first touch of the performance-counter
/// machinery measured ~195 ms on arrakis — paid by every run, including `--short`,
/// which does not display a frequency. Asking only for what a selected field reads
/// drops `System::new_with_specifics` to ~0.5 ms there.
///
/// The plain `cpu` field no longer counts (v0.20.4): its name and core count are read
/// by the concurrent `cpu` probe with [`own_cpu_refresh_kind`] instead, so `sys` loads
/// the CPU list — a ~0.4 ms `/proc/cpuinfo` read on Linux, serial before the scope —
/// only when `cpu-freq` or `cpu-usage` needs it there.
fn cpu_refresh_kind(want_freq: bool, want_usage: bool) -> Option<sysinfo::CpuRefreshKind> {
    if !(want_freq || want_usage) {
        return None;
    }
    let mut kind = sysinfo::CpuRefreshKind::nothing();
    if want_freq {
        kind = kind.with_frequency();
    }
    // Only the non-Windows `cpu-usage` arm reads sysinfo's counters; Windows diffs its
    // own `GetSystemTimes` samples (see the `cpu_usage` block below), so asking sysinfo
    // to prime a reading nothing consumes would be pure cost.
    if want_usage && !cfg!(target_os = "windows") {
        kind = kind.with_usage();
    }
    Some(kind)
}

/// What the concurrent `cpu` probe asks sysinfo for when `sys` has no CPU list: the list
/// alone. Never frequency — on Windows that first touches performance counters, ~195 ms
/// for a field `cpu` does not display — and never usage, which nothing there reads.
fn own_cpu_refresh_kind() -> sysinfo::CpuRefreshKind {
    sysinfo::CpuRefreshKind::nothing()
}

/// Display lines for every sensor that reported a positive temperature.
fn temp_lines(components: &Components, unit: TempUnit) -> Vec<String> {
    components
        .iter()
        .filter_map(|c| {
            c.temperature().and_then(|t| {
                (t > 0.0).then(|| format!("{}: {}", c.label(), unit.format_celsius(t)))
            })
        })
        .collect()
}

/// CPU and core readings first; other sensors keep their relative order after them.
fn sort_temps_cpu_first(temps: &mut [String]) {
    temps.sort_by_key(|a| std::cmp::Reverse(is_cpu_temp(a)));
}

fn is_cpu_temp(line: &str) -> bool {
    let lower = line.to_lowercase();
    lower.contains("cpu") || lower.contains("core")
}

/// Trims leading and trailing whitespace from a CPU brand string, returning `None` if empty.
///
/// x86 `CPUID` brand strings are fixed 48-byte fields often padded with trailing spaces
/// (e.g. `"AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics  "`), which otherwise render extra
/// spaces before `(8C / 16T)`.
fn trim_cpu_brand(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// The CPU name as `cpu` reports it: the first CPU's brand, or `Unknown CPU`.
///
/// On Windows an empty brand falls back to the registry's `ProcessorNameString`: sysinfo
/// reads the brand only through the x86 `CPUID` instruction, so on Windows on ARM it is
/// always empty, and until v0.20.4 the field rendered as `CPU:  (12 cores)`.
fn cpu_brand(cpus: &[sysinfo::Cpu]) -> String {
    if let Some(brand) = cpus.first().and_then(|c| trim_cpu_brand(c.brand())) {
        return brand;
    }
    #[cfg(target_os = "windows")]
    if let Some(name) = windows_cpu_name() {
        return name;
    }
    "Unknown CPU".to_string()
}

/// `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString`, trimmed —
/// the name Windows itself shows, present on x86 and ARM alike.
#[cfg(target_os = "windows")]
fn windows_cpu_name() -> Option<String> {
    crate::win_reg::get_reg_string(
        crate::win_reg::HKEY_LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    )
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
}

/// How much longer to wait before a second sample, given the `interval` the two samples
/// must be apart and the time already `elapsed` since the first. Zero once the interval
/// has passed — the work done in between counts toward it.
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn remaining_wait(
    interval: std::time::Duration,
    elapsed: std::time::Duration,
) -> std::time::Duration {
    interval.saturating_sub(elapsed)
}

/// System-wide CPU usage with retch's own share taken out.
///
/// `usage` is sysinfo's percentage averaged over all `cpus` across `window`; `own` is the
/// CPU time retch and its finished child processes used in that same window. Their share
/// of the machine is `own / (window × cpus)`, which is removed so the figure describes the
/// system rather than the tool measuring it. Clamped at zero, since sampling granularity
/// can make the estimate of retch's share slightly exceed the whole measured load.
fn exclude_own_usage(
    usage: f32,
    own: std::time::Duration,
    window: std::time::Duration,
    cpus: usize,
) -> f32 {
    if cpus == 0 || window.is_zero() {
        return usage;
    }
    let own_pct = 100.0 * own.as_secs_f64() / (window.as_secs_f64() * cpus as f64);
    (f64::from(usage) - own_pct).max(0.0) as f32
}

#[cfg(not(target_os = "windows"))]
fn finish_unix_cpu_usage(
    sys: &mut System,
    t0: std::time::Instant,
    own0: std::time::Duration,
) -> (Option<String>, std::time::Instant, std::time::Duration) {
    let wait = remaining_wait(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL, t0.elapsed());
    if !wait.is_zero() {
        crate::timing::timed("cpu-usage-wait", || std::thread::sleep(wait));
    }
    sys.refresh_cpu_usage();
    let t1 = std::time::Instant::now();
    let own1 = own_cpu_time();
    let window = t1.saturating_duration_since(t0);
    let own = own1.saturating_sub(own0);
    let raw: f32 = sys.cpus().iter().map(|c| c.usage()).sum::<f32>() / sys.cpus().len() as f32;
    // The window now overlaps retch's own probes rather than an idle sleep, so
    // their CPU time would otherwise read as load (+1.3 points on a 32-thread
    // machine, ~+13 on a 4-core one). `raw` still decides whether sysinfo had
    // a reading at all: an idle system may legitimately adjust to 0.0%.
    let usage = exclude_own_usage(raw, own, window, sys.cpus().len());
    let avg = System::load_average().ok();
    let load_str = avg
        .as_ref()
        .map(|a| format!("{:.2}, {:.2}, {:.2}", a.one, a.five, a.fifteen));
    let formatted = if raw > 0.0 {
        match load_str {
            Some(s) => Some(format!("{:.1}% (load: {})", usage, s)),
            None => Some(format!("{:.1}%", usage)),
        }
    } else if avg.as_ref().is_some_and(|a| a.one > 0.0) {
        load_str.map(|s| format!("load: {}", s))
    } else {
        None
    };
    (formatted, t1, own1)
}

/// CPU time used so far by this process (all threads) plus its children that have been
/// waited for — the `curl` and other helpers the probes run.
#[cfg(not(target_os = "windows"))]
fn own_cpu_time() -> std::time::Duration {
    fn to_duration(t: libc::timeval) -> std::time::Duration {
        std::time::Duration::from_secs(t.tv_sec.max(0) as u64)
            + std::time::Duration::from_micros(t.tv_usec.max(0) as u64)
    }
    fn usage(who: libc::c_int) -> std::time::Duration {
        // SAFETY: `rusage` is a plain C struct of integers and `timeval`s, for which the
        // all-zero bit pattern is a valid value.
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `who` is RUSAGE_SELF or RUSAGE_CHILDREN, and `&mut ru` points to a live,
        // correctly sized `rusage` that getrusage only writes into for the call's duration.
        if unsafe { libc::getrusage(who, &mut ru) } != 0 {
            return std::time::Duration::ZERO;
        }
        to_duration(ru.ru_utime) + to_duration(ru.ru_stime)
    }
    usage(libc::RUSAGE_SELF) + usage(libc::RUSAGE_CHILDREN)
}

/// CPU time used so far by this process and its child processes on Windows, via an
/// anonymous Job Object (`JobObjectBasicAccountingInformation`) with a `GetProcessTimes`
/// fallback.
#[cfg(target_os = "windows")]
fn own_cpu_time() -> std::time::Duration {
    win_cpu::own_cpu_time()
}

/// Pick the clock for one Windows `own_cpu_time` snapshot.
///
/// `GetProcessTimes` covers the process lifetime. Job Object accounting starts at
/// `AssignProcessToJobObject`. `max(process, job)` at each sample is **not**
/// `max(process Δ, job Δ)`: if the process had already accumulated more CPU than the
/// job window, subtracting two mixed snapshots ignores child-process time. Once a job
/// reading is available, use it alone (it already includes this process and its
/// children from assignment onward).
#[cfg(any(target_os = "windows", test))]
fn combine_own_cpu_ticks(proc_ticks: u64, job_ticks: Option<u64>) -> u64 {
    job_ticks.unwrap_or(proc_ticks)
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
fn should_probe_load(want_load: bool) -> bool {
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
/// table for nothing: 6.6–11.8 ms of `sys-init` on chani, with `audio` waiting behind it.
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
fn needs_process_list(should_collect: impl Fn(&str) -> bool) -> bool {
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
fn needs_active_interface(want_net: bool, want_net_io: bool) -> bool {
    want_net || want_net_io
}

fn detect_wm_for_collect(want_wm: bool) -> Option<String> {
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

impl SystemInfo {
    /// Collects system information using sysinfo and environment probes.
    ///
    /// This method aggregates data from the operating system, hardware,
    /// and current user environment into a `SystemInfo` struct.
    pub fn collect(opts: CollectOptions) -> anyhow::Result<Self> {
        Self::collect_inner(opts, None)
    }

    /// Collects system information while reusing and updating counter baselines in `state`.
    ///
    /// On repeated ticks (such as `--watch`), CPU, process, disk-I/O, and network-I/O
    /// baselines carried forward from the previous tick avoid sleeping for a fresh baseline
    /// window and yield true full-interval rates.
    pub fn collect_with_state(
        opts: CollectOptions,
        state: &mut CollectState,
    ) -> anyhow::Result<Self> {
        Self::collect_inner(opts, Some(state))
    }

    fn collect_inner(
        opts: CollectOptions,
        mut state: Option<&mut CollectState>,
    ) -> anyhow::Result<Self> {
        crate::timing::start_with(opts.timing);
        let should_collect = |field_name: &str| -> bool {
            match &opts.fields {
                Some(fields) => {
                    let norm_field = field_name.to_lowercase().replace(['-', '_'], " ");
                    let norm_field_no_spaces = norm_field.replace(' ', "");
                    fields.iter().any(|f| {
                        let norm_f = f.to_lowercase().replace(['-', '_'], " ");
                        norm_f == norm_field || norm_f.replace(' ', "") == norm_field_no_spaces
                    })
                }
                None => true,
            }
        };

        let want_cpu = should_collect("cpu");
        let want_cpu_freq =
            should_collect("cpu-freq") || should_collect("cpu freq") || should_collect("cpu_freq");
        let want_cpu_usage = should_collect("cpu-usage")
            || should_collect("cpu usage")
            || should_collect("cpu_usage");
        let want_cpu_cache = should_collect("cpu-cache")
            || should_collect("cpu cache")
            || should_collect("cpu_cache");
        let want_uptime = should_collect("uptime");
        let want_boot_time =
            want_uptime || should_collect("boot-time") || should_collect("boot time");
        let want_arch = should_collect("arch");
        let want_net = should_collect("net");
        let want_domain = !opts.private && should_collect("domain");
        let want_domain_search =
            !opts.private && (should_collect("domain-search") || should_collect("domain search"));
        let want_battery = should_collect("battery");
        let want_init = should_collect("init") || should_collect("init system");
        let want_chassis = should_collect("chassis");
        let want_bootmgr = should_collect("bootmgr") || should_collect("boot");
        let want_login_manager = should_collect("login-manager") || should_collect("lm");
        let want_brightness = should_collect("brightness");
        let want_power_adapter = should_collect("power-adapter");
        let want_power_profile = should_collect("power-profile") || should_collect("power");
        let want_gpu_usage = should_collect("gpu-usage") || should_collect("vram");
        let want_tpm = should_collect("tpm");
        let want_virtualization = should_collect("virtualization") || should_collect("virt");
        let want_security = should_collect("security");
        let want_datetime = should_collect("datetime")
            || should_collect("date-time")
            || should_collect("date time");
        let want_top = should_collect("top");
        let want_codec = should_collect("codec");
        let want_editor = should_collect("editor");
        let want_terminal = should_collect("terminal");
        let want_terminal_font = should_collect("terminal font")
            || should_collect("terminal-font")
            || should_collect("terminal_font");
        let want_terminal_theme = should_collect("terminal-theme")
            || should_collect("terminal theme")
            || should_collect("terminal_theme");
        let want_terminal_size = should_collect("terminal size")
            || should_collect("terminal-size")
            || should_collect("terminal_size");
        let want_user = should_collect("user");
        let want_users = should_collect("users");
        let want_wm = should_collect("wm") || should_collect("window manager");
        let want_desktop = should_collect("desktop");
        let want_wm_theme =
            should_collect("wm-theme") || should_collect("wm theme") || should_collect("wm_theme");
        let want_wallpaper = should_collect("wallpaper");

        // Windows: sample cumulative CPU times only when `cpu-usage` is requested so short and
        // default runs skip Job Object creation and Win32 accounting overhead.
        #[cfg(target_os = "windows")]
        let prev_win_cpu = if want_cpu_usage {
            state.as_deref_mut().and_then(|s| s.win_cpu.take())
        } else {
            if let Some(st) = state.as_deref_mut() {
                st.win_cpu = None;
            }
            None
        };
        #[cfg(target_os = "windows")]
        let (cpu_sample0, cpu_t0, cpu_usage_own0) = if let Some((s0, t0, own0)) = prev_win_cpu {
            (Some(s0), t0, own0)
        } else if want_cpu_usage {
            (win_cpu::sample(), std::time::Instant::now(), own_cpu_time())
        } else {
            (None, std::time::Instant::now(), std::time::Duration::ZERO)
        };

        // Disk/network I/O are rates, and the kernel only exposes cumulative counters, so
        // they need two samples and an interval. Take the first here — before the
        // concurrent probes — unless a previous `--watch` tick already supplied one, and diff
        // it after them.
        let want_disk_io = should_collect("disk-io") || should_collect("disk io");
        let want_net_io = should_collect("net-io") || should_collect("net io");
        let prev_disk_io = if want_disk_io {
            state.as_deref_mut().and_then(|s| s.disk_io.take())
        } else {
            if let Some(st) = state.as_deref_mut() {
                st.disk_io = None;
            }
            None
        };
        let prev_net_io = if want_net_io {
            state.as_deref_mut().and_then(|s| s.net_io.take())
        } else {
            if let Some(st) = state.as_deref_mut() {
                st.net_io = None;
            }
            None
        };
        let disk_io_0 = if want_disk_io {
            Some(
                prev_disk_io
                    .unwrap_or_else(|| (crate::io::sample_disk_io(), std::time::Instant::now())),
            )
        } else {
            None
        };
        let net_io_0 = if want_net_io {
            Some(
                prev_net_io
                    .unwrap_or_else(|| (crate::io::sample_net_io(), std::time::Instant::now())),
            )
        } else {
            None
        };

        // Start network-bound HTTP probes first so DNS/TCP handshakes overlap local setup.
        let weather_location = opts.weather_location.clone();
        let weather_unit = opts.weather_unit;
        let weather_handle = if !opts.offline && should_collect("weather") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("weather", || {
                    crate::weather::detect_weather(weather_location.as_deref(), weather_unit)
                })
            }))
        } else {
            None
        };
        let public_ip_handle = if !(opts.offline || opts.private) && should_collect("public ip") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("public-ip", crate::network::detect_public_ip)
            }))
        } else {
            None
        };

        // Probes that borrow nothing start here, before the serial setup below, so the
        // ~0.1-0.35 ms a new thread waits for an idle core to wake (measured on arrakis;
        // C3 exit latency is 350 us) overlaps `sys-init`, `os`, `disk` and the rest instead
        // of following them (v0.20.5). Only the probes that borrow `sys` wait for the
        // scope further down. All are joined there.
        #[cfg(not(target_os = "windows"))]
        let prev_cpu = if want_cpu_usage {
            state.as_deref_mut().and_then(|s| s.cpu_sys.take())
        } else {
            if let Some(st) = state.as_deref_mut() {
                st.cpu_sys = None;
            }
            None
        };
        #[cfg(not(target_os = "windows"))]
        let sys_want_cpu_usage = want_cpu_usage && prev_cpu.is_none();
        #[cfg(target_os = "windows")]
        let sys_want_cpu_usage = want_cpu_usage;
        let sys_needs_cpus = cpu_refresh_kind(want_cpu_freq, sys_want_cpu_usage).is_some();
        // The `cpu` name/topology probe when `sys` will not load the CPU list anyway:
        // - Linux parses `/proc/cpuinfo` in a single read (also extracting `physical`), falling
        //   back to `sysinfo` only for ARM implementer/part names or malformed files.
        // - Windows queries `RelationProcessorCore` once for both `physical` and hybrid tiers.
        let cpu_early_handle = (want_cpu && !sys_needs_cpus).then(|| {
            std::thread::spawn(move || -> (String, usize, Option<usize>, Option<String>) {
                crate::timing::timed("cpu", || {
                    #[cfg(target_os = "linux")]
                    {
                        if let Some((brand_opt, logical_ci, physical)) =
                            std::fs::read_to_string("/proc/cpuinfo")
                                .ok()
                                .and_then(|c| parse_linux_cpuinfo(&c))
                        {
                            let (brand, logical) = match brand_opt {
                                Some(brand) => (brand, logical_ci),
                                None => System::new_with_specifics(
                                    sysinfo::RefreshKind::nothing()
                                        .with_cpu(own_cpu_refresh_kind()),
                                )
                                .map(|own| (cpu_brand(own.cpus()), own.cpus().len()))
                                .unwrap_or_else(|_| (cpu_brand(&[]), logical_ci)),
                            };
                            return (brand, logical, physical, hybrid_cores(logical));
                        }
                        let (brand, logical) = System::new_with_specifics(
                            sysinfo::RefreshKind::nothing().with_cpu(own_cpu_refresh_kind()),
                        )
                        .map(|own| (cpu_brand(own.cpus()), own.cpus().len()))
                        .unwrap_or_else(|_| (cpu_brand(&[]), 0));
                        (
                            brand,
                            logical,
                            System::physical_core_count().ok(),
                            hybrid_cores(logical),
                        )
                    }
                    #[cfg(target_os = "windows")]
                    {
                        let (brand, logical) = System::new_with_specifics(
                            sysinfo::RefreshKind::nothing().with_cpu(own_cpu_refresh_kind()),
                        )
                        .map(|own| (cpu_brand(own.cpus()), own.cpus().len()))
                        .unwrap_or_else(|_| (cpu_brand(&[]), 0));
                        let (physical, hybrid) = windows_physical_and_hybrid_cores(logical);
                        (brand, logical, physical, hybrid)
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
                    {
                        let (brand, logical) = System::new_with_specifics(
                            sysinfo::RefreshKind::nothing().with_cpu(own_cpu_refresh_kind()),
                        )
                        .map(|own| (cpu_brand(own.cpus()), own.cpus().len()))
                        .unwrap_or_else(|_| (cpu_brand(&[]), 0));
                        (brand, logical, None, hybrid_cores(logical))
                    }
                })
            })
        });
        let cpu_physical_handle = if want_cpu
            && ((sys_needs_cpus && !cfg!(target_os = "windows"))
                || !cfg!(any(target_os = "linux", target_os = "windows")))
        {
            Some(std::thread::spawn(move || {
                crate::timing::timed("cpu-physical", || System::physical_core_count().ok())
            }))
        } else {
            None
        };
        let cpu_cache_handle = want_cpu_cache.then(|| {
            std::thread::spawn(move || crate::timing::timed("cpu-cache", detect_cpu_cache))
        });
        let gpu_handle = if should_collect("gpu") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("gpu", || {
                    gpu::detect_gpus()
                        .into_iter()
                        .map(|g| g.format())
                        .collect::<Vec<String>>()
                })
            }))
        } else {
            None
        };
        let npu_handle = should_collect("npu")
            .then(|| std::thread::spawn(|| crate::timing::timed("npu", crate::npu::detect_npus)));
        let packages_handle = if should_collect("packages") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("packages", crate::packages::detect_packages)
            }))
        } else {
            None
        };
        // The active interface (and `--long`/`--full` domain queries that depend on `active_interface`,
        // plus interface enumeration when `net` itself is selected) run together on one worker thread
        // inside the concurrent scope.
        let long_mode = opts.long;
        let need_active_iface = needs_active_interface(want_net, want_net_io);
        let network_ips_handle = if need_active_iface {
            Some(std::thread::spawn(move || {
                let (detected_local_ip, active_interface) = crate::timing::timed(
                    "net",
                    crate::network::detect_active_interface_and_local_ip,
                );
                let networks = if want_net {
                    crate::timing::timed("net-detail", || {
                        crate::network::detect_networks_for_mode(
                            active_interface.as_deref(),
                            detected_local_ip.as_deref(),
                            long_mode,
                        )
                    })
                } else {
                    Vec::new()
                };
                let local_ip = if want_net { detected_local_ip } else { None };
                let domain = if want_domain {
                    crate::timing::timed("domain", || {
                        crate::network::detect_domain_with_active_iface(active_interface.as_deref())
                    })
                } else {
                    None
                };
                let domain_search = if want_domain_search {
                    crate::timing::timed("domain-search", crate::network::detect_domain_search)
                } else {
                    Vec::new()
                };
                (
                    (local_ip, active_interface),
                    networks,
                    domain,
                    domain_search,
                )
            }))
        } else {
            None
        };
        let domain_early_handle =
            (!need_active_iface && (want_domain || want_domain_search)).then(|| {
                std::thread::spawn(move || {
                    let domain = if want_domain {
                        crate::timing::timed("domain", crate::network::detect_domain)
                    } else {
                        None
                    };
                    let domain_search = if want_domain_search {
                        crate::timing::timed("domain-search", crate::network::detect_domain_search)
                    } else {
                        Vec::new()
                    };
                    (domain, domain_search)
                })
            });
        let motherboard_handle = if should_collect("motherboard") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("motherboard", crate::motherboard::detect_motherboard)
            }))
        } else {
            None
        };
        let bios_handle = if should_collect("bios") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("bios", crate::bios::detect_bios)
            }))
        } else {
            None
        };
        let displays_handle = if should_collect("display") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("display", crate::display::detect_displays)
            }))
        } else {
            None
        };
        // `audio` borrows nothing (it took `&sys` and never read it). Until v0.20.29 it
        // ran inside the scope, after `sys-init`, which off Linux also loaded the process
        // table just for it: ~13–17 ms of delay on chani before CoreAudio even started.
        let audio_handle = if should_collect("audio") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("audio", crate::audio::detect_audio_devices)
            }))
        } else {
            None
        };
        let wifi_handle = if should_collect("wifi") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("wifi", crate::network::detect_wifi)
            }))
        } else {
            None
        };
        let bluetooth_handle = if should_collect("bluetooth") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("bluetooth", crate::bluetooth::detect_bluetooth)
            }))
        } else {
            None
        };
        let ui_theme_and_fonts_handle = if should_collect("theme")
            || should_collect("icons")
            || should_collect("cursor")
            || should_collect("font")
        {
            Some(std::thread::spawn(move || {
                crate::timing::timed("theme+fonts", crate::theme::detect_ui_theme_and_fonts)
            }))
        } else {
            None
        };
        let camera_handle = if should_collect("camera") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("camera", crate::camera::detect_camera)
            }))
        } else {
            None
        };
        let gamepad_handle = if should_collect("gamepad") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("gamepad", crate::gamepad::detect_gamepad)
            }))
        } else {
            None
        };
        let physical_disks_handle = if should_collect("phys disk") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("phys-disk", crate::disk::detect_physical_disks)
            }))
        } else {
            None
        };
        let physical_memory_handle = if should_collect("phys mem") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("phys-mem", crate::memory::detect_physical_memory)
            }))
        } else {
            None
        };
        let battery_handle = want_battery.then(|| {
            std::thread::spawn(move || crate::timing::timed("battery", format_battery_info))
        });
        let cpu_freq_range_handle = want_cpu_freq.then(|| {
            std::thread::spawn(move || crate::timing::timed("cpu-freq", detect_cpu_freq_range))
        });
        // `temp` and `wm` borrow nothing from `sys`. Until v0.20.27 they ran serially
        // after the scope waited for weather (~24 ms together on Linux). Starting them
        // here overlaps that cost with weather instead of adding it after.
        let temp_unit = opts.temp_unit;
        let temp_handle = if should_collect("temp") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("temp", || {
                    Components::new_with_refreshed_list()
                        .map(|c| temp_lines(&c, temp_unit))
                        .unwrap_or_default()
                })
            }))
        } else {
            None
        };
        let wm_handle = if want_wm || want_wm_theme || want_wallpaper {
            Some(std::thread::spawn(move || {
                crate::timing::timed("wm", || detect_wm_for_collect(want_wm))
            }))
        } else {
            None
        };
        let desktop_from_env = if want_desktop || want_wm_theme || want_wallpaper {
            std::env::var("XDG_CURRENT_DESKTOP")
                .or_else(|_| std::env::var("DESKTOP_SESSION"))
                .or_else(|_| std::env::var("XDG_SESSION_DESKTOP"))
                .or_else(|_| std::env::var("GDMSESSION"))
                .ok()
                .map(|s| normalize_desktop_name(&s))
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let desktop_proc_handle =
            if (want_desktop || want_wm_theme || want_wallpaper) && desktop_from_env.is_none() {
                Some(std::thread::spawn(|| {
                    crate::timing::timed("desktop-proc", detect_desktop_from_proc)
                }))
            } else {
                None
            };
        let need_misc_long = want_init
            || want_chassis
            || want_bootmgr
            || want_login_manager
            || want_brightness
            || want_power_adapter
            || want_power_profile
            || want_tpm
            || want_virtualization
            || want_editor
            || want_terminal_size
            || want_users;
        let security_handle = want_security.then(|| {
            std::thread::spawn(|| {
                crate::timing::timed("security", crate::security::detect_security)
            })
        });
        let codec_handle = want_codec.then(|| {
            std::thread::spawn(|| crate::timing::timed("codec", crate::codec::detect_codecs))
        });
        let gpu_usage_handle = want_gpu_usage.then(|| {
            std::thread::spawn(|| {
                crate::timing::timed("gpu-usage", crate::gpu_usage::detect_gpu_usage)
            })
        });
        // Take the baseline process CPU sample concurrently before `scope` so `--long` and
        // `--full` pay zero extra sleep wait; isolated `--fields top` tops up to
        // `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` (~200 ms) later.
        #[cfg(target_os = "macos")]
        let prev_mac_top = if want_top {
            state.as_deref_mut().and_then(|s| s.mac_top.take())
        } else {
            if let Some(st) = state.as_deref_mut() {
                st.mac_top = None;
            }
            None
        };
        #[cfg(not(target_os = "macos"))]
        let prev_top = if want_top {
            state.as_deref_mut().and_then(|s| s.top_sys.take())
        } else {
            if let Some(st) = state.as_deref_mut() {
                st.top_sys = None;
            }
            None
        };
        let need_top_init = {
            #[cfg(target_os = "macos")]
            {
                want_top && prev_mac_top.is_none()
            }
            #[cfg(not(target_os = "macos"))]
            {
                want_top && prev_top.is_none()
            }
        };
        let top_init_handle = need_top_init.then(|| {
            std::thread::spawn(|| {
                crate::timing::timed("top-init", || {
                    #[cfg(target_os = "macos")]
                    {
                        crate::macos_ffi::sample_top_baseline(std::process::id())
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let rk = sysinfo::ProcessRefreshKind::nothing()
                            .with_cpu()
                            .with_memory()
                            .without_tasks();
                        let sys = System::new_with_specifics(
                            sysinfo::RefreshKind::nothing()
                                .with_cpu(sysinfo::CpuRefreshKind::nothing())
                                .with_processes(rk),
                        )
                        .ok();
                        let t0 = std::time::Instant::now();
                        (sys, t0, rk)
                    }
                })
            })
        });
        let misc_long_handle = need_misc_long.then(|| {
            std::thread::spawn(move || {
                let init_system = if want_init {
                    crate::timing::timed("init", detect_init_system)
                } else {
                    None
                };
                let chassis = if want_chassis {
                    crate::timing::timed("chassis", detect_chassis)
                } else {
                    None
                };
                let bootmgr = if want_bootmgr {
                    crate::timing::timed("bootmgr", detect_bootmgr)
                } else {
                    None
                };
                let login_manager = if want_login_manager {
                    crate::timing::timed("login-manager", detect_login_manager)
                } else {
                    None
                };
                let brightness = if want_brightness {
                    crate::timing::timed("brightness", detect_brightness)
                } else {
                    None
                };
                let power_adapter = if want_power_adapter {
                    crate::timing::timed("power-adapter", detect_power_adapter)
                } else {
                    None
                };
                let power_profile = if want_power_profile {
                    crate::timing::timed("power-profile", crate::power::detect_power_profile)
                } else {
                    None
                };
                let tpm = if want_tpm {
                    crate::timing::timed("tpm", detect_tpm)
                } else {
                    None
                };
                let virtualization = if want_virtualization {
                    crate::timing::timed(
                        "virtualization",
                        crate::virtualization::detect_virtualization,
                    )
                } else {
                    None
                };
                let editor = if want_editor {
                    std::env::var("VISUAL")
                        .ok()
                        .filter(|s| !s.is_empty())
                        .or_else(|| std::env::var("EDITOR").ok().filter(|s| !s.is_empty()))
                        .and_then(|raw| crate::timing::timed("editor", || resolve_editor(&raw)))
                } else {
                    None
                };
                let terminal_size = if want_terminal_size {
                    crate::timing::timed("terminal-size", crate::terminal::detect_terminal_size)
                } else {
                    None
                };
                let users = if want_users {
                    #[cfg(target_os = "windows")]
                    {
                        crate::win_users::active_user_session_count()
                    }
                    #[cfg(not(target_os = "windows"))]
                    {
                        crate::timing::timed("users", Users::new_with_refreshed_list)
                            .map(|users| {
                                users
                                    .iter()
                                    .filter(|user| {
                                        user.id()
                                            .to_string()
                                            .parse::<u32>()
                                            .map(|uid| uid >= 1000)
                                            .unwrap_or(false)
                                    })
                                    .count()
                            })
                            .unwrap_or(0)
                    }
                } else {
                    0
                };
                (
                    init_system,
                    chassis,
                    bootmgr,
                    login_manager,
                    brightness,
                    power_adapter,
                    power_profile,
                    tpm,
                    virtualization,
                    editor,
                    terminal_size,
                    users,
                )
            })
        });
        let input_handle = if should_collect("keyboard") || should_collect("mouse") {
            Some(std::thread::spawn(|| {
                crate::timing::timed("input", crate::input::detect_input_devices)
            }))
        } else {
            None
        };
        let dns_handle = if !opts.private && should_collect("dns") {
            Some(std::thread::spawn(|| {
                crate::timing::timed("dns", crate::network::detect_dns)
            }))
        } else {
            None
        };
        let btrfs_handle = if should_collect("btrfs") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("btrfs", crate::btrfs::detect_btrfs)
            }))
        } else {
            None
        };
        let zpool_handle = if should_collect("zpool") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("zpool", crate::zfs::detect_zpool)
            }))
        } else {
            None
        };
        let media_handle = if should_collect("media") || should_collect("player") {
            Some(std::thread::spawn(move || {
                crate::timing::timed("media", crate::media::detect_media)
            }))
        } else {
            None
        };
        // Vulkan/OpenGL/OpenCL are collected together: all three dlopen a loader and
        // talk to the same driver stack, so splitting them across threads would buy
        // contention rather than overlap.
        let gpu_apis_handle =
            if should_collect("vulkan") || should_collect("opengl") || should_collect("opencl") {
                Some(std::thread::spawn(move || {
                    crate::timing::timed("gpu-apis", crate::gpu_api::detect_gpu_apis)
                }))
            } else {
                None
            };

        let mut refresh_kind = sysinfo::RefreshKind::nothing();
        // `cpu-cache` is deliberately absent: `detect_cpu_cache()` reads its own source
        // and never touches `sys`, so it never needed the CPU list.
        let sys_has_cpus = match cpu_refresh_kind(want_cpu_freq, sys_want_cpu_usage) {
            Some(cpu_kind) => {
                refresh_kind = refresh_kind.with_cpu(cpu_kind);
                true
            }
            None => false,
        };
        if should_collect("memory")
            || should_collect("swap")
            || should_collect("phys mem")
            || should_collect("phys-mem")
        {
            refresh_kind = refresh_kind.with_memory(sysinfo::MemoryRefreshKind::everything());
        }
        if needs_process_list(should_collect) {
            refresh_kind = refresh_kind.with_processes(sysinfo::ProcessRefreshKind::nothing());
        }

        // `mut` is only needed off-Windows (refresh_cpu_usage below); on Windows CPU usage
        // comes from GetSystemTimes, so `sys` is never mutated there.
        #[cfg_attr(target_os = "windows", allow(unused_mut))]
        let mut sys =
            crate::timing::timed("sys-init", || System::new_with_specifics(refresh_kind))?;
        // On Unix, `sys-init` just took the first CPU-usage sample (see `cpu_refresh_kind`).
        // Mark when, so the `cpu_usage` block only waits for whatever part of sysinfo's
        // minimum interval the probes in between have not already spent.
        #[cfg(not(target_os = "windows"))]
        let cpu_usage_t0 = std::time::Instant::now();
        // retch's own CPU time at the same moment, so its share of the window can be taken
        // back out of the reading (see `exclude_own_usage`).
        #[cfg(not(target_os = "windows"))]
        let cpu_usage_own0 = if sys_want_cpu_usage {
            own_cpu_time()
        } else {
            std::time::Duration::ZERO
        };

        let os = crate::timing::timed("os", || {
            #[cfg(target_os = "macos")]
            {
                let ver = System::os_version().ok();
                let build = crate::macos_ffi::get_macos_os_build();
                if let Some(formatted) = format_macos_os(ver.as_deref(), build.as_deref()) {
                    return formatted;
                }
            }
            #[cfg(target_os = "linux")]
            {
                if let Some(formatted) = detect_linux_os() {
                    return formatted;
                }
            }
            System::long_os_version()
                .or_else(|_| System::name())
                .unwrap_or_else(|_| "Unknown".to_string())
        });

        let kernel = crate::timing::timed("kernel", || System::kernel_version().ok());
        let hostname = crate::timing::timed("host", || System::host_name().ok());

        // `cpu`'s name and logical count: from `sys` when it already loaded the CPU list
        // for `cpu-freq`/`cpu-usage` (free here), otherwise read by the concurrent `cpu`
        // probe below, off the serial path.
        let cpu_from_sys: Option<(String, usize)> =
            (want_cpu && sys_has_cpus).then(|| (cpu_brand(sys.cpus()), sys.cpus().len()));
        let memory = if should_collect("memory") {
            format_memory_usage(sys.used_memory(), sys.total_memory())
        } else {
            String::new()
        };

        let swap = if should_collect("swap") {
            if sys.total_swap() > 0 {
                format_memory_usage(sys.used_swap(), sys.total_swap())
            } else {
                "No swap".to_string()
            }
        } else {
            String::new()
        };

        let uptime = if want_uptime {
            format!(
                "{}s",
                crate::timing::timed("uptime", || System::uptime().unwrap_or(0))
            )
        } else {
            String::new()
        };

        let disks: Vec<String> = if should_collect("disk") {
            let disks_list =
                crate::timing::timed("disk", || crate::disk::detect_logical_disks(opts.full));
            let format_disk = |(mount, total, avail, fs): &(String, u64, u64, String)| {
                format_logical_disk(mount, *total, *avail, fs)
            };
            if !opts.long {
                let home = dirs::home_dir().unwrap_or_else(|| std::path::PathBuf::from("/"));
                let home_path = std::path::Path::new(&home);
                let best = disks_list
                    .iter()
                    .filter(|(mp, ..)| home_path.starts_with(mp))
                    .max_by_key(|(mp, ..)| std::path::Path::new(mp).components().count());
                if let Some(disk) = best {
                    vec![format_disk(disk)]
                } else {
                    disks_list.iter().map(format_disk).collect()
                }
            } else {
                disks_list.iter().map(format_disk).collect()
            }
        } else {
            Vec::new()
        };

        let arch = if want_arch {
            crate::timing::timed("arch", System::cpu_arch)
        } else {
            String::new()
        };

        let processes = if should_collect("procs") {
            #[cfg(target_os = "linux")]
            {
                crate::timing::timed("procs", crate::proc_tree::task_count)
            }
            #[cfg(target_os = "macos")]
            {
                crate::timing::timed("procs", crate::macos_ffi::process_count)
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                sys.processes().len()
            }
        } else {
            0
        };

        let load_avg = if should_probe_load(should_collect("load")) {
            System::load_average().ok().and_then(|avg| {
                if avg.one > 0.0 || avg.five > 0.0 {
                    Some(format!(
                        "{:.2}, {:.2}, {:.2}",
                        avg.one, avg.five, avg.fifteen
                    ))
                } else {
                    None
                }
            })
        } else {
            None
        };

        // Compute slow system queries concurrently in parallel threads
        let (
            gpu,
            packages,
            public_ip,
            ((local_ip, active_interface), networks, net_domain, net_domain_search),
            (early_domain, early_domain_search),
            motherboard,
            bios,
            displays,
            audio,
            wifi,
            bluetooth,
            (ui_theme, icons, cursor, font),
            camera,
            gamepad,
            physical_disks,
            physical_memory,
            weather,
            btrfs,
            zpool,
            (media, player),
            gpu_apis,
            shell,
            (cpu, cpu_cores, early_cpu_physical, cpu_hybrid),
            cpu_physical,
            cpu_cache,
            battery,
            cpu_freq_range,
            (
                init_system,
                chassis,
                bootmgr,
                login_manager,
                brightness,
                power_adapter,
                power_profile,
                tpm,
                virtualization,
                editor,
                terminal_size,
                users,
            ),
            (terminal, terminal_font, terminal_theme),
            (detected_wm, detected_desktop, wm_theme, wallpaper),
            security,
            codec,
            gpu_usage,
            npu,
        ) = crate::timing::timed("scope", || {
            let mut wm_h = wm_handle;
            let mut dp_h = desktop_proc_handle;
            let mut de_env = desktop_from_env;
            std::thread::scope(|s| {
                // With `cpu-freq`/`cpu-usage`, `sys` already holds the CPU list, so the
                // name comes from it and only the hybrid/topology check runs here.
                let cpu_cores_handle = if want_cpu && sys_has_cpus {
                    let known = cpu_from_sys.clone();
                    Some(
                        s.spawn(move || -> (String, usize, Option<usize>, Option<String>) {
                            crate::timing::timed("cpu", || {
                                let (brand, logical) = known.unwrap_or_else(|| {
                                    System::new_with_specifics(
                                        sysinfo::RefreshKind::nothing()
                                            .with_cpu(own_cpu_refresh_kind()),
                                    )
                                    .map(|own| (cpu_brand(own.cpus()), own.cpus().len()))
                                    .unwrap_or_else(|_| (cpu_brand(&[]), 0))
                                });
                                #[cfg(target_os = "windows")]
                                {
                                    let (physical, hybrid) =
                                        windows_physical_and_hybrid_cores(logical);
                                    (brand, logical, physical, hybrid)
                                }
                                #[cfg(not(target_os = "windows"))]
                                {
                                    (brand, logical, None, hybrid_cores(logical))
                                }
                            })
                        }),
                    )
                } else {
                    None
                };
                // `shell` reports the running shell's version by spawning the shell to ask it,
                // which on Windows means starting PowerShell — measured at ~570 ms on arrakis.
                // Until v0.17.6 that ran serially after this scope and was the largest single
                // cost in `--long` and `--full`; here it overlaps the other probes instead. It
                // only reads `sys`.
                let shell_handle = if should_collect("shell") {
                    Some(s.spawn(|| {
                        crate::timing::timed("shell", || crate::shell::detect_shell(&sys))
                    }))
                } else {
                    None
                };
                let terminal_handle = if want_terminal || want_terminal_font || want_terminal_theme
                {
                    Some(s.spawn(|| {
                        let detected = crate::timing::timed("terminal", || {
                            crate::terminal::detect_terminal(&sys)
                        });
                        let term_font = if want_terminal_font {
                            crate::timing::timed("terminal-font", || {
                                crate::terminal::detect_terminal_font(detected.as_deref())
                            })
                        } else {
                            None
                        };
                        let term_theme = if want_terminal_theme {
                            crate::timing::timed("terminal-theme", || {
                                crate::terminal::detect_terminal_theme(detected.as_deref())
                            })
                        } else {
                            None
                        };
                        let term = if want_terminal { detected } else { None };
                        (term, term_font, term_theme)
                    }))
                } else {
                    None
                };
                let cosmetic_handle = if want_wm_theme || want_wallpaper {
                    let wm_h = wm_h.take();
                    let dp_h = dp_h.take();
                    let de_env = de_env.take();
                    Some(s.spawn(move || {
                        let det_wm = wm_h.and_then(|h| h.join().ok().flatten());
                        let det_desktop =
                            de_env.or_else(|| dp_h.and_then(|h| h.join().ok().flatten()));
                        let wm_theme = if want_wm_theme {
                            crate::timing::timed("wm-theme", || {
                                crate::theme::detect_wm_theme(
                                    det_wm.as_deref(),
                                    det_desktop.as_deref(),
                                )
                            })
                        } else {
                            None
                        };
                        let wallpaper = if want_wallpaper {
                            crate::timing::timed("wallpaper", || {
                                crate::theme::detect_wallpaper(
                                    det_desktop.as_deref(),
                                    det_wm.as_deref(),
                                )
                            })
                        } else {
                            None
                        };
                        (det_wm, det_desktop, wm_theme, wallpaper)
                    }))
                } else {
                    None
                };
                (
                    gpu_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    packages_handle.and_then(|h| h.join().ok().flatten()),
                    public_ip_handle.and_then(|h| h.join().ok().flatten()),
                    network_ips_handle
                        .map(|h| {
                            h.join()
                                .unwrap_or(((None, None), Vec::new(), None, Vec::new()))
                        })
                        .unwrap_or(((None, None), Vec::new(), None, Vec::new())),
                    domain_early_handle
                        .map(|h| h.join().unwrap_or((None, Vec::new())))
                        .unwrap_or((None, Vec::new())),
                    motherboard_handle.and_then(|h| h.join().ok().flatten()),
                    bios_handle.and_then(|h| h.join().ok().flatten()),
                    displays_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    audio_handle.and_then(|h| h.join().ok().flatten()),
                    wifi_handle.and_then(|h| h.join().ok().flatten()),
                    bluetooth_handle.and_then(|h| h.join().ok().flatten()),
                    ui_theme_and_fonts_handle
                        .map(|h| h.join().unwrap_or((None, None, None, None)))
                        .unwrap_or((None, None, None, None)),
                    camera_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    gamepad_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    physical_disks_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    physical_memory_handle.and_then(|h| h.join().ok().flatten()),
                    weather_handle.and_then(|h| h.join().ok().flatten()),
                    btrfs_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    zpool_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    media_handle
                        .map(|h| h.join().unwrap_or((None, None)))
                        .unwrap_or((None, None)),
                    gpu_apis_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    shell_handle.and_then(|h| h.join().ok().flatten()),
                    cpu_early_handle
                        .map(|h| h.join().unwrap_or_default())
                        .or_else(|| cpu_cores_handle.map(|h| h.join().unwrap_or_default()))
                        .unwrap_or_default(),
                    cpu_physical_handle.and_then(|h| h.join().ok().flatten()),
                    cpu_cache_handle.and_then(|h| h.join().ok().flatten()),
                    battery_handle.and_then(|h| h.join().ok().flatten()),
                    cpu_freq_range_handle.and_then(|h| h.join().ok().flatten()),
                    misc_long_handle
                        .map(|h| {
                            h.join().unwrap_or((
                                None, None, None, None, None, None, None, None, None, None, None, 0,
                            ))
                        })
                        .unwrap_or((
                            None, None, None, None, None, None, None, None, None, None, None, 0,
                        )),
                    terminal_handle
                        .map(|h| h.join().unwrap_or((None, None, None)))
                        .unwrap_or((None, None, None)),
                    cosmetic_handle
                        .map(|h| h.join().unwrap_or((None, None, None, None)))
                        .unwrap_or_else(|| {
                            (
                                wm_h.and_then(|h| h.join().ok().flatten()),
                                de_env.or_else(|| dp_h.and_then(|h| h.join().ok().flatten())),
                                None,
                                None,
                            )
                        }),
                    security_handle.and_then(|h| h.join().ok().flatten()),
                    codec_handle.and_then(|h| h.join().ok().flatten()),
                    gpu_usage_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                    npu_handle
                        .map(|h| h.join().unwrap_or_default())
                        .unwrap_or_default(),
                )
            })
        });

        let final_cpu_physical = early_cpu_physical.or(cpu_physical);
        let cpu_core_info = if want_cpu {
            cpu_hybrid.unwrap_or_else(|| format_cpu_cores_plain(cpu_cores, final_cpu_physical))
        } else {
            String::new()
        };

        let mut temps = temp_handle
            .map(|h| h.join().unwrap_or_default())
            .unwrap_or_default();
        sort_temps_cpu_first(&mut temps);

        let boot_time = if want_boot_time {
            let boot_timestamp =
                crate::timing::timed("boot-time", || System::boot_time().unwrap_or(0));
            format_boot_time(boot_timestamp)
        } else {
            String::new()
        };

        let desktop = if want_desktop { detected_desktop } else { None };

        // CPU frequency (current from sysinfo + min/max range computed concurrently above)
        let cpu_freq = if want_cpu_freq {
            sys.cpus().first().map(|c| {
                let current = format!("{:.2} GHz", c.frequency() as f64 / 1000.0);
                if let Some((min_khz, max_khz)) = cpu_freq_range {
                    let min_ghz = min_khz as f64 / 1_000_000.0;
                    let max_ghz = max_khz as f64 / 1_000_000.0;
                    format!("{} ({:.2} \u{2013} {:.2} GHz)", current, min_ghz, max_ghz)
                } else {
                    current
                }
            })
        } else {
            None
        };

        // CPU usage. On Unix, sysinfo needs a delta between two refreshes at least
        // `MINIMUM_CPU_UPDATE_INTERVAL` apart (200 ms on Linux and macOS). The first refresh
        // was `sys-init`, before the concurrent scope, so only the part of the interval the
        // scope has not already used is waited out — in `--long` usually none of it. Until
        // v0.19.2 this slept the full 200 ms *after* the scope, which RETCH_TIMING showed as
        // pure serial waste (scope 237 ms, then 200 ms more). On Windows we instead diff the
        // GetSystemTimes sample taken before the concurrent scope against a fresh one — the
        // collection window is the delta, so no sleep is added to the run.
        let cpu_usage = if want_cpu_usage {
            #[cfg(not(target_os = "windows"))]
            {
                if let Some((mut cpu_sys, t0, own0)) = prev_cpu {
                    let (formatted, t1, own1) = finish_unix_cpu_usage(&mut cpu_sys, t0, own0);
                    if let Some(st) = state.as_deref_mut() {
                        st.cpu_sys = Some((cpu_sys, t1, own1));
                    }
                    formatted
                } else {
                    let (formatted, t1, own1) =
                        finish_unix_cpu_usage(&mut sys, cpu_usage_t0, cpu_usage_own0);
                    if let Some(st) = state.as_deref_mut() {
                        st.cpu_sys = Some((sys, t1, own1));
                    }
                    formatted
                }
            }
            #[cfg(target_os = "windows")]
            {
                // The concurrent scope above is usually the sampling window; only top it up
                // to a ~100 ms floor when few fields were requested (so an isolated
                // `--fields cpu-usage` still reads sensibly rather than sampling noise).
                let floor = std::time::Duration::from_millis(100);
                let elapsed = cpu_t0.elapsed();
                if elapsed < floor {
                    std::thread::sleep(floor - elapsed);
                }
                match (cpu_sample0, win_cpu::sample()) {
                    (Some(s0), Some(s1)) => {
                        let t1 = std::time::Instant::now();
                        let own1 = own_cpu_time();
                        let window = t1.saturating_duration_since(cpu_t0);
                        let own = own1.saturating_sub(cpu_usage_own0);
                        let raw = win_cpu::usage_percent(s0, s1);
                        let logical_cpus = if cpu_cores > 0 {
                            cpu_cores
                        } else {
                            std::thread::available_parallelism()
                                .map(|n| n.get())
                                .unwrap_or(1)
                        };
                        let usage = exclude_own_usage(raw, own, window, logical_cpus);
                        if let Some(st) = state.as_deref_mut() {
                            st.win_cpu = Some((s1, t1, own1));
                        }
                        if raw > 0.0 {
                            Some(format!("{:.1}%", usage))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
        } else {
            None
        };

        // Second I/O sample. Deliberately after the `cpu_usage` block above: on Unix that
        // block may still wait out the rest of sysinfo's minimum refresh interval, and taking
        // the second sample afterwards folds any such wait into the window instead of paying
        // for it twice. The floor below therefore only ever fires for a request so small that
        // neither the concurrent scope nor a prior `--watch` tick filled it.
        let (disk_io, net_io) = if disk_io_0.is_some() || net_io_0.is_some() {
            let floor = std::time::Duration::from_millis(100);
            let min_elapsed = [
                disk_io_0.as_ref().map(|(_, t)| t.elapsed()),
                net_io_0.as_ref().map(|(_, t)| t.elapsed()),
            ]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(floor);
            if min_elapsed < floor {
                std::thread::sleep(floor - min_elapsed);
            }
            let disk_io = if let Some((before, t0)) = disk_io_0 {
                let after = crate::io::sample_disk_io();
                let t1 = std::time::Instant::now();
                let elapsed_secs = t1.saturating_duration_since(t0).as_secs_f64();
                let lines = crate::io::compute_rates(&before, &after, elapsed_secs)
                    .iter()
                    .map(|r| crate::io::format_io_line(r, "R", "W"))
                    .collect();
                if let Some(st) = state.as_deref_mut() {
                    st.disk_io = Some((after, t1));
                }
                lines
            } else {
                Vec::new()
            };
            let net_io = if let Some((before, t0)) = net_io_0 {
                let after = crate::io::sample_net_io();
                let t1 = std::time::Instant::now();
                let elapsed_secs = t1.saturating_duration_since(t0).as_secs_f64();
                let rates = crate::io::compute_rates(&before, &after, elapsed_secs);
                let lines = crate::io::select_net_rates(rates, active_interface.as_deref())
                    .iter()
                    .map(|r| crate::io::format_io_line(r, "RX", "TX"))
                    .collect();
                if let Some(st) = state.as_deref_mut() {
                    st.net_io = Some((after, t1));
                }
                lines
            } else {
                Vec::new()
            };
            (disk_io, net_io)
        } else {
            (Vec::new(), Vec::new())
        };

        let top = if want_top {
            #[cfg(target_os = "macos")]
            {
                let (lines, next_sample) = crate::timing::timed("top", || {
                    let Some(sample) =
                        prev_mac_top.or_else(|| top_init_handle.and_then(|h| h.join().ok()))
                    else {
                        return (Vec::new(), None);
                    };
                    let wait = remaining_wait(
                        sysinfo::MINIMUM_CPU_UPDATE_INTERVAL,
                        sample.taken_at.elapsed(),
                    );
                    if !wait.is_zero() {
                        std::thread::sleep(wait);
                    }
                    let (entries, next_sample) = crate::macos_ffi::finish_top_sample_with_next(
                        &sample,
                        std::process::id(),
                        3,
                    );
                    (format_top_processes(&entries, 3), Some(next_sample))
                });
                if let (Some(st), Some(next_sample)) = (state, next_sample) {
                    st.mac_top = Some(next_sample);
                }
                lines
            }
            #[cfg(not(target_os = "macos"))]
            {
                let (lines, next_state) = crate::timing::timed("top", || {
                    let (sys_opt, t0, rk) = prev_top
                        .map(|(s, t, r)| (Some(s), t, r))
                        .or_else(|| top_init_handle.and_then(|h| h.join().ok()))
                        .unwrap_or((
                            None,
                            std::time::Instant::now(),
                            sysinfo::ProcessRefreshKind::nothing(),
                        ));
                    let Some(mut top_sys) = sys_opt else {
                        return (Vec::new(), None);
                    };
                    let floor =
                        sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + std::time::Duration::from_millis(5);
                    let elapsed = t0.elapsed();
                    if elapsed < floor {
                        std::thread::sleep(floor - elapsed);
                    }
                    top_sys.refresh_processes_specifics(sysinfo::ProcessesToUpdate::All, true, rk);
                    let t1 = std::time::Instant::now();
                    let own_pid = std::process::id();
                    let entries: Vec<(String, u32, f32, u64)> = top_sys
                        .processes()
                        .iter()
                        .filter_map(|(pid, proc)| {
                            let raw_pid = pid.as_u32();
                            if raw_pid == own_pid {
                                return None;
                            }
                            let cpu = proc.cpu_usage();
                            let mem = proc.memory();
                            if cpu <= 0.0 && mem == 0 {
                                return None;
                            }
                            let name = proc.name().to_string_lossy().into_owned();
                            Some((name, raw_pid, cpu, mem))
                        })
                        .collect();
                    (format_top_processes(&entries, 3), Some((top_sys, t1, rk)))
                });
                if let (Some(st), Some(next_state)) = (state, next_state) {
                    st.top_sys = Some(next_state);
                }
                lines
            }
        } else {
            Vec::new()
        };

        let datetime = if want_datetime {
            crate::timing::timed("datetime", || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|d| format_local_datetime(d.as_secs()))
            })
        } else {
            None
        };

        let locale = if should_collect("locale") {
            std::env::var("LC_ALL")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| std::env::var("LC_MESSAGES").ok().filter(|s| !s.is_empty()))
                .or_else(|| std::env::var("LANG").ok().filter(|s| !s.is_empty()))
        } else {
            None
        };

        // Keyboards and mice come from one probe (`input_handle`), so they are collected
        // together and then split rather than probing twice.
        let (keyboard, mouse) = match input_handle.and_then(|h| h.join().ok()) {
            Some((kbds, mice)) => (
                if should_collect("keyboard") {
                    kbds
                } else {
                    Vec::new()
                },
                if should_collect("mouse") {
                    mice
                } else {
                    Vec::new()
                },
            ),
            None => (Vec::new(), Vec::new()),
        };

        let wm = if want_wm { detected_wm } else { None };

        let dns = dns_handle.and_then(|h| h.join().ok()).unwrap_or_default();
        let domain = net_domain.or(early_domain);
        let domain_search = if !net_domain_search.is_empty() {
            net_domain_search
        } else {
            early_domain_search
        };

        // Current logged in user
        let current_user = if want_user {
            resolve_current_user(
                std::env::var("USER").ok().as_deref(),
                std::env::var("LOGNAME").ok().as_deref(),
                std::env::var("USERNAME").ok().as_deref(),
                cfg!(target_os = "windows"),
            )
        } else {
            None
        };

        crate::timing::mark("collect-done");

        Ok(Self {
            os,
            kernel,
            hostname,
            arch,
            cpu,
            cpu_cores,
            cpu_core_info,
            memory,
            swap,
            uptime,
            processes,
            load_avg,
            disks,
            temps,
            networks,
            boot_time,
            battery,
            shell,
            terminal,
            desktop,
            cpu_freq,
            users,
            gpu,
            packages,
            current_user,
            local_ip,
            public_ip,
            active_interface,
            motherboard,
            bios,
            displays,
            audio,
            wifi,
            bluetooth,
            ui_theme,
            icons,
            cursor,
            font,
            terminal_font,
            camera,
            gamepad,
            cpu_cache,
            cpu_usage,
            physical_disks,
            vulkan: gpu_apis.vulkan,
            opengl: gpu_apis.opengl,
            opencl: gpu_apis.opencl,
            disk_io,
            net_io,
            physical_memory,
            init_system,
            chassis,
            locale,
            bootmgr,
            editor,
            weather,
            wm,
            dns,
            domain,
            domain_search,
            terminal_size,
            btrfs,
            zpool,
            login_manager,
            brightness,
            power_adapter,
            keyboard,
            mouse,
            tpm,
            media,
            player,
            wm_theme,
            wallpaper,
            terminal_theme,
            virtualization,
            security,
            datetime,
            top,
            codec,
            power_profile,
            gpu_usage,
            npu,
        })
    }
}

/// Resolve the active login user name from platform-appropriate environment variables.
///
/// Empty or whitespace-only values are ignored so blank variables never emit an empty `User`
/// field. Windows prefers `%USERNAME%` (falling back to `$USER`), while Unix prefers `$USER`
/// (falling back to `$LOGNAME`).
fn resolve_current_user(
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

/// Formats a list of physical `(level, kind, size_kb)` CPU cache instances into a compact
/// single-line summary such as `"L1d: 8x32K, L1i: 8x32K, L2: 8x1M, L3: 16M"` or, on hybrid
/// CPUs with distinct cache sizes at the same level,
/// `"L1d: 6x128K + 6x64K, L1i: 6x192K + 6x128K, L2: 16M + 4M"`.
///
/// Each tuple in `entries` represents one physical cache instance. Buckets are ordered by
/// `(level, kind)` (`"Data"` before `"Instruction"` before `"Unified"`). Within each label,
/// distinct `size_kb` tiers are kept in first-seen order (so P-core tiers precede E-core
/// tiers) with their instance counts (`Nx` when `N > 1`, bare size when `N == 1`). Exact MiB
/// multiples format as `NM`, fractional MiB as `N.XXM` (trailing zeros stripped), and smaller
/// sizes as `NK`.
fn format_cpu_cache_entries(entries: &[(u32, &str, u64)]) -> Option<String> {
    struct CacheBucket {
        label: String,
        tiers: Vec<(u64, usize)>,
    }

    let mut buckets: std::collections::BTreeMap<(u32, u8), CacheBucket> =
        std::collections::BTreeMap::new();

    for &(level, kind, size_kb) in entries {
        if level == 0 || size_kb == 0 {
            continue;
        }
        let (subrank, label) = match (level, kind) {
            (1, "Data") => (0u8, "L1d".to_string()),
            (1, "Instruction") => (1u8, "L1i".to_string()),
            (1, "Unified") => (2u8, "L1".to_string()),
            (n, "Data" | "Instruction" | "Unified") => (0u8, format!("L{n}")),
            _ => continue,
        };
        let bucket = buckets
            .entry((level, subrank))
            .or_insert_with(|| CacheBucket {
                label,
                tiers: Vec::new(),
            });
        if let Some(tier) = bucket.tiers.iter_mut().find(|(s, _)| *s == size_kb) {
            tier.1 += 1;
        } else {
            bucket.tiers.push((size_kb, 1));
        }
    }

    if buckets.is_empty() {
        return None;
    }

    let fmt_size = |kb: u64| -> String {
        if kb >= 1024 && kb.is_multiple_of(1024) {
            format!("{}M", kb / 1024)
        } else if kb >= 1024 {
            format!("{:.2}", kb as f64 / 1024.0)
                .trim_end_matches('0')
                .trim_end_matches('.')
                .to_string()
                + "M"
        } else {
            format!("{}K", kb)
        }
    };

    let parts: Vec<String> = buckets
        .into_values()
        .map(|bucket| {
            let tier_strs: Vec<String> = bucket
                .tiers
                .into_iter()
                .map(|(size_kb, count)| {
                    let s = fmt_size(size_kb);
                    if count > 1 {
                        format!("{count}x{s}")
                    } else {
                        s
                    }
                })
                .collect();
            format!("{}: {}", bucket.label, tier_strs.join(" + "))
        })
        .collect();

    Some(parts.join(", "))
}

/// Per-perflevel CPU cache topology read from macOS `hw.perflevelN.*` (or top-level `hw.*`)
/// sysctls.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Default)]
struct MacosPerfLevelCache {
    physical_cpus: u64,
    logical_cpus: u64,
    l1d_bytes: Option<u64>,
    l1i_bytes: Option<u64>,
    l2_bytes: Option<u64>,
    cpus_per_l2: Option<u64>,
    l3_bytes: Option<u64>,
    cpus_per_l3: Option<u64>,
}

/// Pure helper: converts macOS per-perflevel cache topology records into physical cache
/// instances and formats them via [`format_cpu_cache_entries`].
///
/// For each perflevel:
/// - L1d and L1i are per physical core (`physical_cpus`, falling back to `logical_cpus`).
/// - L2 instance count is `(logical_cpus / cpus_per_l2).max(1)` when `cpus_per_l2` is present,
///   or `1` otherwise.
/// - L3 instance count is `(logical_cpus / cpus_per_l3).max(1)` when `cpus_per_l3` is present,
///   or `1` otherwise.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn format_macos_cpu_cache(levels: &[MacosPerfLevelCache]) -> Option<String> {
    let mut entries: Vec<(u32, &'static str, u64)> = Vec::new();
    for lvl in levels {
        let logical = lvl.logical_cpus.max(lvl.physical_cpus).max(1);
        let l1_count = if lvl.physical_cpus > 0 {
            lvl.physical_cpus
        } else {
            logical
        };
        if let Some(bytes) = lvl.l1d_bytes.filter(|&b| b >= 1024) {
            let kb = bytes / 1024;
            for _ in 0..l1_count {
                entries.push((1, "Data", kb));
            }
        }
        if let Some(bytes) = lvl.l1i_bytes.filter(|&b| b >= 1024) {
            let kb = bytes / 1024;
            for _ in 0..l1_count {
                entries.push((1, "Instruction", kb));
            }
        }
        if let Some(bytes) = lvl.l2_bytes.filter(|&b| b >= 1024) {
            let kb = bytes / 1024;
            let count = lvl
                .cpus_per_l2
                .filter(|&n| n > 0)
                .map_or(1, |per_l2| (logical / per_l2).max(1));
            for _ in 0..count {
                entries.push((2, "Unified", kb));
            }
        }
        if let Some(bytes) = lvl.l3_bytes.filter(|&b| b >= 1024) {
            let kb = bytes / 1024;
            let count = lvl
                .cpus_per_l3
                .filter(|&n| n > 0)
                .map_or(1, |per_l3| (logical / per_l3).max(1));
            for _ in 0..count {
                entries.push((3, "Unified", kb));
            }
        }
    }
    format_cpu_cache_entries(&entries)
}

/// Parses Linux `/proc/cpuinfo` in a single pass, returning
/// `(brand_override, logical_cpus, physical_cores)`.
///
/// Matches `sysinfo`'s `get_physical_core_count()` logic (`(core_id, physical_id)` pairs,
/// falling back to per-`processor` entries when `core id` / `physical id` are absent).
/// Leaves `brand_override` as `None` when ARM `CPU implementer` + `CPU part` IDs are
/// present so callers still defer to `sysinfo`'s ARM part-number lookup table.
#[cfg(any(target_os = "linux", test))]
fn parse_linux_cpuinfo(content: &str) -> Option<(Option<String>, usize, Option<usize>)> {
    use std::collections::HashSet;

    let mut logical = 0usize;
    let mut seen_first_proc = false;
    let mut in_first_proc = false;
    let mut first_model_name: Option<String> = None;
    let mut first_has_impl = false;
    let mut first_has_part = false;

    let mut physical_set: HashSet<String> = HashSet::new();
    let mut proc_id = "";
    let mut core_id = "";
    let mut physical_id = "";

    let flush_core =
        |set: &mut HashSet<String>, core: &mut &str, phys: &mut &str, cpu: &mut &str| {
            if !core.is_empty() && !phys.is_empty() {
                set.insert(format!("{core} {phys}"));
            } else if !cpu.is_empty() {
                set.insert((*cpu).to_string());
            }
            *core = "";
            *phys = "";
            *cpu = "";
        };

    for line in content.lines() {
        if line.is_empty() {
            flush_core(
                &mut physical_set,
                &mut core_id,
                &mut physical_id,
                &mut proc_id,
            );
            in_first_proc = false;
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        match key {
            "processor" => {
                proc_id = val;
                if val.parse::<usize>().is_ok() {
                    logical += 1;
                    if !seen_first_proc {
                        seen_first_proc = true;
                        in_first_proc = true;
                    } else {
                        in_first_proc = false;
                    }
                }
            }
            "core id" => core_id = val,
            "physical id" => physical_id = val,
            "model name" if in_first_proc && first_model_name.is_none() => {
                first_model_name = trim_cpu_brand(val);
            }
            "CPU implementer" if in_first_proc => first_has_impl = true,
            "CPU part" if in_first_proc => first_has_part = true,
            _ => {}
        }
    }
    flush_core(
        &mut physical_set,
        &mut core_id,
        &mut physical_id,
        &mut proc_id,
    );

    if logical == 0 {
        return None;
    }

    let brand = if first_has_impl && first_has_part {
        None
    } else {
        first_model_name
    };
    let physical = (!physical_set.is_empty()).then_some(physical_set.len());
    Some((brand, logical, physical))
}

/// Formats battery state, time remaining, health, and hardware identity from [`crate::battery`].
fn format_battery_info() -> Option<String> {
    crate::battery::get_battery_info().map(|bat| {
        let pct = bat.percentage;
        let state = match bat.state {
            crate::battery::BatteryState::Charging => "charging",
            crate::battery::BatteryState::Discharging => "discharging",
            crate::battery::BatteryState::Full => "full",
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

/// Parses a Linux sysfs cache `size` string (e.g. `"32K"`, `"16M"`, `"1280K"`) into KiB.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_sysfs_cache_size_kb(size_raw: &str) -> Option<u64> {
    let s = size_raw.trim();
    if let Some(k) = s.strip_suffix('K') {
        k.parse::<u64>().ok()
    } else if let Some(m) = s.strip_suffix('M') {
        m.parse::<u64>().ok().map(|n| n * 1024)
    } else {
        s.parse::<u64>().ok()
    }
}

/// Parses a Linux sysfs CPU list range (e.g. `"0-1"`, `"0,12"`, `"0-3,8-11"`) into sorted
/// logical CPU indices. Returns an empty vector on malformed input.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_cpu_list_range(list: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in list.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let (Ok(start), Ok(end)) = (start_s.trim().parse::<u32>(), end_s.trim().parse::<u32>())
            else {
                return Vec::new();
            };
            if start > end || end - start > 4096 {
                return Vec::new();
            }
            out.extend(start..=end);
        } else if let Ok(single) = part.parse::<u32>() {
            out.push(single);
        } else {
            return Vec::new();
        }
    }
    out
}

/// Walks a Linux `/sys/devices/system/cpu` directory across `cpu<N>/cache/index*` entries,
/// deduplicating shared physical cache instances via `shared_cpu_list` while skipping CPUs and
/// cache indices already covered by an earlier CPU's `shared_cpu_list`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cpu_cache_in(cpu_root: &std::path::Path) -> Option<String> {
    use std::collections::HashSet;
    use std::fs;

    let mut cpu_dirs: Vec<(u32, std::path::PathBuf)> = fs::read_dir(cpu_root)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            let name = path.file_name()?.to_str()?;
            let idx: u32 = name.strip_prefix("cpu")?.parse().ok()?;
            path.join("cache").is_dir().then_some((idx, path))
        })
        .collect();

    if cpu_dirs.is_empty() {
        return None;
    }
    cpu_dirs.sort_by_key(|(idx, _)| *idx);

    let mut seen_instances: HashSet<(u32, String, String)> = HashSet::new();
    let mut owned: Vec<(u32, String, u64)> = Vec::new();
    // Pairs of `(index_dir_name, cpu_idx)` covered by an earlier CPU's `shared_cpu_list` for that
    // cache index (e.g. L3 `"0-23"` covers `("index3", 1..=23)`).
    let mut covered_index_cpus: HashSet<(String, u32)> = HashSet::new();
    // CPUs whose entire set of cache indices was shared with an earlier CPU (e.g. SMT siblings).
    let mut fully_covered_cpus: HashSet<u32> = HashSet::new();

    for (cpu_idx, cpu_path) in cpu_dirs {
        if fully_covered_cpus.contains(&cpu_idx) {
            continue;
        }
        let Ok(indices) = fs::read_dir(cpu_path.join("cache")) else {
            continue;
        };
        let mut index_paths: Vec<std::path::PathBuf> = indices
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        index_paths.sort();

        let mut common_shared: Option<Vec<u32>> = None;
        let mut skipped_indices: Vec<String> = Vec::new();
        let mut all_read_had_list = true;

        for path in index_paths {
            let index_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string);
            if let Some(ref idx_name) = index_name {
                if covered_index_cpus.contains(&(idx_name.clone(), cpu_idx)) {
                    skipped_indices.push(idx_name.clone());
                    continue;
                }
            }

            let Ok(level_str) = fs::read_to_string(path.join("level")) else {
                continue;
            };
            let Ok(level) = level_str.trim().parse::<u32>() else {
                continue;
            };
            let Ok(kind_raw) = fs::read_to_string(path.join("type")) else {
                continue;
            };
            let kind = kind_raw.trim().to_string();
            let Ok(size_str) = fs::read_to_string(path.join("size")) else {
                continue;
            };
            let Some(size_kb) = parse_sysfs_cache_size_kb(&size_str) else {
                continue;
            };

            let shared_list_raw = fs::read_to_string(path.join("shared_cpu_list"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let shared = if let Some(list_str) = shared_list_raw {
                let parsed = parse_cpu_list_range(&list_str);
                if parsed.is_empty() {
                    all_read_had_list = false;
                } else {
                    if let Some(ref idx_name) = index_name {
                        for &c in &parsed {
                            covered_index_cpus.insert((idx_name.clone(), c));
                        }
                    }
                    match &mut common_shared {
                        None => common_shared = Some(parsed),
                        Some(common) => common.retain(|c| parsed.contains(c)),
                    }
                }
                list_str
            } else {
                all_read_had_list = false;
                fs::read_to_string(path.join("shared_cpu_map"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("cpu{cpu_idx}"))
            };

            if seen_instances.insert((level, kind.clone(), shared)) {
                owned.push((level, kind, size_kb));
            }
        }

        if all_read_had_list {
            if let Some(common) = common_shared {
                for sibling in common {
                    if sibling != cpu_idx
                        && skipped_indices
                            .iter()
                            .all(|idx| covered_index_cpus.contains(&(idx.clone(), sibling)))
                    {
                        fully_covered_cpus.insert(sibling);
                    }
                }
            }
        }
    }

    let refs: Vec<(u32, &str, u64)> = owned.iter().map(|(l, k, s)| (*l, k.as_str(), *s)).collect();
    format_cpu_cache_entries(&refs)
}

/// Parses raw `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` records returned by
/// `GetLogicalProcessorInformationEx(RelationCache, ...)` into a formatted CPU cache string.
///
/// Each variable-length record starts with `(relationship: u32, size: u32)`. For
/// `RelationCache` (`2`), `CACHE_RELATIONSHIP` begins at byte offset 8:
/// - `level: u8` at offset 8
/// - `associativity: u8` at offset 9
/// - `line_size: u16` at offset 10..12
/// - `cache_size: u32` (in bytes) at offset 12..16
/// - `cache_type: u32` (`PROCESSOR_CACHE_TYPE`) at offset 16..20 (`0` = Unified,
///   `1` = Instruction, `2` = Data, `3` = Trace)
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_windows_cache_records(buf: &[u8]) -> Option<String> {
    const RELATION_CACHE: u32 = 2;
    const MIN_CACHE_RECORD_LEN: usize = 20;

    let mut entries: Vec<(u32, &'static str, u64)> = Vec::new();
    let mut offset = 0usize;
    while offset + 8 <= buf.len() {
        let rel = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        let size = u32::from_le_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]) as usize;
        if size < 8 || offset + size > buf.len() {
            break;
        }
        if rel == RELATION_CACHE && size >= MIN_CACHE_RECORD_LEN {
            let rec = &buf[offset..offset + size];
            let level = u32::from(rec[8]);
            let cache_size_bytes = u32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]) as u64;
            let cache_type = u32::from_le_bytes([rec[16], rec[17], rec[18], rec[19]]);
            let kind = match cache_type {
                0 => Some("Unified"),
                1 => Some("Instruction"),
                2 => Some("Data"),
                _ => None,
            };
            if let Some(k) = kind {
                if cache_size_bytes >= 1024 {
                    entries.push((level, k, cache_size_bytes / 1024));
                }
            }
        }
        offset += size;
    }

    format_cpu_cache_entries(&entries)
}

/// Parses raw `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` records returned by
/// `GetLogicalProcessorInformationEx(RelationProcessorCore, ...)` into a hybrid `"NP + NE / NT"`
/// string when the CPU has two distinct `EfficiencyClass` tiers.
///
/// For `RelationProcessorCore` (`0`), `PROCESSOR_RELATIONSHIP` begins at byte offset 8:
/// - `flags: u8` at offset 8
/// - `efficiency_class: u8` at offset 9 (higher value = higher performance / P-core)
/// - `reserved: [u8; 20]` at offset 10..30
/// - `group_count: u16` at offset 30..32
/// - `group_mask: [GROUP_AFFINITY; group_count]` starting at offset 32, where each
///   `GROUP_AFFINITY` starts with `mask: usize` (`KAFFINITY` bitmask of logical processors
///   in that core) followed by `group: u16` and `reserved: [u16; 3]`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_windows_processor_cores(buf: &[u8]) -> (usize, Option<usize>, Option<String>) {
    const RELATION_PROCESSOR_CORE: u32 = 0;
    const GROUP_MASK_OFFSET: usize = 32;
    const GROUP_AFFINITY_SIZE: usize = std::mem::size_of::<usize>() + 8;
    const MASK_BYTES: usize = std::mem::size_of::<usize>();

    let mut class_to_count: std::collections::HashMap<u64, usize> =
        std::collections::HashMap::new();
    let mut total_accounted = 0usize;
    let mut physical_cores = 0usize;
    let mut offset = 0usize;

    while offset + 8 <= buf.len() {
        let rel = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        let size = u32::from_le_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]) as usize;
        if size < 8 || offset + size > buf.len() {
            break;
        }
        if rel == RELATION_PROCESSOR_CORE && size >= GROUP_MASK_OFFSET + GROUP_AFFINITY_SIZE {
            let rec = &buf[offset..offset + size];
            let efficiency_class = u64::from(rec[9]);
            let group_count = usize::from(u16::from_le_bytes([rec[30], rec[31]]));
            let mut core_threads = 0usize;
            for g in 0..group_count {
                let goff = GROUP_MASK_OFFSET + g * GROUP_AFFINITY_SIZE;
                if goff + MASK_BYTES > rec.len() {
                    break;
                }
                let mut mask_arr = [0u8; MASK_BYTES];
                mask_arr.copy_from_slice(&rec[goff..goff + MASK_BYTES]);
                let mask = usize::from_ne_bytes(mask_arr);
                core_threads += mask.count_ones() as usize;
            }
            physical_cores += 1;
            if core_threads > 0 {
                *class_to_count.entry(efficiency_class).or_insert(0) += core_threads;
                total_accounted += core_threads;
            }
        }
        offset += size;
    }

    let physical = (physical_cores > 0).then_some(physical_cores);
    let hybrid = if class_to_count.len() <= 2 {
        hybrid_label(&class_to_count, total_accounted, total_accounted)
    } else {
        None
    };
    (total_accounted, physical, hybrid)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_windows_processor_core_classes(buf: &[u8], logical: usize) -> Option<String> {
    let (accounted, _, hybrid) = parse_windows_processor_cores(buf);
    if accounted == logical {
        hybrid
    } else {
        None
    }
}

/// Returns `(physical_cores, hybrid_label)` from a single
/// `GetLogicalProcessorInformationEx(RelationProcessorCore, ...)` query on Windows.
#[cfg(target_os = "windows")]
fn windows_physical_and_hybrid_cores(logical: usize) -> (Option<usize>, Option<String>) {
    if let Some(buf) = win_cpu::query_logical_processor_info_ex(win_cpu::RELATION_PROCESSOR_CORE) {
        let (accounted, physical, hybrid) = parse_windows_processor_cores(&buf);
        let hybrid = if accounted == logical { hybrid } else { None };
        return (physical, hybrid);
    }
    (System::physical_core_count().ok(), None)
}

/// Combines SMBIOS Type 4 `(low_mhz, high_mhz)` speeds and per-core `CallNtPowerInformation`
/// `MaxMhz` readings into a `(min_khz, max_khz)` pair for [`detect_cpu_freq_range`].
///
/// - On modern AMD/Intel Windows systems, SMBIOS Type 4 reports base speed in `CurrentSpeed`
///   (e.g. `3300` MHz) and boost/turbo speed in `MaxSpeed` (e.g. `5125` MHz).
/// - On hybrid CPUs where `CallNtPowerInformation` reports distinct nominal `MaxMhz` per core
///   cluster (e.g. E-core base `2600` MHz, P-core base `3400` MHz), those bounds widen the
///   range if SMBIOS only reported one cluster's base speed.
/// - When SMBIOS is unavailable (e.g. inside a sandbox or stripped VM) and `core_max_mhz`
///   has only a single uniform value (`min == max`), returns `None` rather than repeating
///   the current nominal frequency as a fake range.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn windows_freq_range_khz(
    smbios_mhz: Option<(u64, u64)>,
    core_max_mhz: &[u32],
) -> Option<(u64, u64)> {
    let mut min_mhz: Option<u64> = None;
    let mut max_mhz: Option<u64> = None;

    if let Some((s_low, s_high)) = smbios_mhz {
        if s_low > 0 {
            min_mhz = Some(s_low);
        }
        if s_high > 0 {
            max_mhz = Some(s_high);
        }
    }

    for &m in core_max_mhz {
        let m = u64::from(m);
        if m > 0 {
            min_mhz = Some(min_mhz.map_or(m, |cur| cur.min(m)));
            max_mhz = Some(max_mhz.map_or(m, |cur| cur.max(m)));
        }
    }

    let (low, high) = (min_mhz?, max_mhz?);
    if low == 0 || low > high {
        return None;
    }
    if smbios_mhz.is_none() && low == high {
        return None;
    }
    Some((low * 1000, high * 1000))
}

/// Detects CPU cache sizes and instance counts across all cores/clusters.
///
/// - Linux: walks `/sys/devices/system/cpu/cpu*/cache/index*` and deduplicates shared
///   physical cache instances via `shared_cpu_list`.
/// - macOS: reads per-perflevel `hw.perflevelN.*` sysctls (`hw.nperflevels`), falling back
///   to top-level `hw.l*cachesize` sysctls if unavailable.
/// - Windows: queries `GetLogicalProcessorInformationEx(RelationCache, ...)`.
pub fn detect_cpu_cache() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        cpu_cache_in(std::path::Path::new("/sys/devices/system/cpu"))
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn sysctlbyname(
                name: *const i8,
                oldp: *mut std::ffi::c_void,
                oldlenp: *mut usize,
                newp: *mut std::ffi::c_void,
                newlen: usize,
            ) -> i32;
        }

        // Reads a 32-bit (`CTLTYPE_INT`) or 64-bit (`CTLTYPE_QUAD`) unsigned integer sysctl.
        let read_uint = |key: &str| -> Option<u64> {
            let name = std::ffi::CString::new(key).ok()?;
            let mut buf = [0u8; 8];
            let mut size = buf.len();
            // SAFETY: `name` is a NUL-terminated C string and `buf` is a writable 8-byte buffer.
            let ret = unsafe {
                sysctlbyname(
                    name.as_ptr(),
                    buf.as_mut_ptr() as *mut std::ffi::c_void,
                    &mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if ret != 0 {
                return None;
            }
            let val = match size {
                4 => u64::from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])),
                8 => u64::from_ne_bytes(buf),
                _ => return None,
            };
            (val > 0).then_some(val)
        };

        if let Some(nlevels) = read_uint("hw.nperflevels") {
            let mut levels = Vec::with_capacity(nlevels as usize);
            for i in 0..nlevels {
                let logical = read_uint(&format!("hw.perflevel{i}.logicalcpu")).unwrap_or(0);
                let physical =
                    read_uint(&format!("hw.perflevel{i}.physicalcpu")).unwrap_or(logical);
                levels.push(MacosPerfLevelCache {
                    physical_cpus: physical,
                    logical_cpus: logical,
                    l1d_bytes: read_uint(&format!("hw.perflevel{i}.l1dcachesize")),
                    l1i_bytes: read_uint(&format!("hw.perflevel{i}.l1icachesize")),
                    l2_bytes: read_uint(&format!("hw.perflevel{i}.l2cachesize")),
                    cpus_per_l2: read_uint(&format!("hw.perflevel{i}.cpusperl2")),
                    l3_bytes: read_uint(&format!("hw.perflevel{i}.l3cachesize")),
                    cpus_per_l3: read_uint(&format!("hw.perflevel{i}.cpusperl3")),
                });
            }
            if let Some(s) = format_macos_cpu_cache(&levels) {
                return Some(s);
            }
        }

        let logical = read_uint("hw.logicalcpu").unwrap_or(1);
        let physical = read_uint("hw.physicalcpu").unwrap_or(logical);
        let fallback = [MacosPerfLevelCache {
            physical_cpus: physical,
            logical_cpus: logical,
            l1d_bytes: read_uint("hw.l1dcachesize"),
            l1i_bytes: read_uint("hw.l1icachesize"),
            l2_bytes: read_uint("hw.l2cachesize"),
            cpus_per_l2: read_uint("hw.cpusperl2"),
            l3_bytes: read_uint("hw.l3cachesize"),
            cpus_per_l3: read_uint("hw.cpusperl3"),
        }];
        format_macos_cpu_cache(&fallback)
    }
    #[cfg(target_os = "windows")]
    {
        let buf = win_cpu::query_logical_processor_info_ex(win_cpu::RELATION_CACHE)?;
        parse_windows_cache_records(&buf)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Formats a CPU core topology string.
///
/// Returns `"NP + NE / NT"` on Intel hybrid CPUs (different max frequencies per cluster),
/// `"NC / NT"` when physical < logical (hyperthreading), or `"N cores"` otherwise.
pub fn format_cpu_cores(logical: usize, physical: Option<usize>) -> String {
    hybrid_cores(logical).unwrap_or_else(|| format_cpu_cores_plain(logical, physical))
}

/// The host's hybrid P/E string, if it is a hybrid CPU: cpufreq max-frequency tiers on
/// Linux, `hw.perflevel*` sysctls on macOS, `GetLogicalProcessorInformationEx`
/// `EfficiencyClass` tiers on Windows, `None` elsewhere. Split out of
/// [`format_cpu_cores`] so `collect` can run it on a different thread from the
/// physical-core count (v0.20.4); the two together are exactly `format_cpu_cores`.
fn hybrid_cores(logical: usize) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        detect_hybrid_cores(logical)
    }
    #[cfg(target_os = "macos")]
    {
        detect_macos_hybrid_cores(logical)
    }
    #[cfg(target_os = "windows")]
    {
        let buf = win_cpu::query_logical_processor_info_ex(win_cpu::RELATION_PROCESSOR_CORE)?;
        parse_windows_processor_core_classes(&buf, logical)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = logical;
        None
    }
}

/// Pure fallback formatter used when no hybrid (P/E) topology is detected.
///
/// `Some(p)` with `p < logical` → `"{p}C / {logical}T"` (SMT/hyperthreading present);
/// otherwise `"{logical} cores"`. This is split out of [`format_cpu_cores`] so it can
/// be unit-tested deterministically: [`format_cpu_cores`] reads the *host's* real CPU
/// topology (`/sys/.../cpufreq` on Linux, `hw.perflevel*` sysctls on macOS) and returns
/// a `"NP + ME / KT"` string on hybrid machines, so calling it with fixed arguments does
/// not exercise this fallback path on such hardware (which is exactly what made the old
/// tests fail on Intel P/E hybrids).
fn format_cpu_cores_plain(logical: usize, physical: Option<usize>) -> String {
    match physical {
        Some(p) if p < logical => format!("{}C / {}T", p, logical),
        _ => format!("{} cores", logical),
    }
}

/// On Linux, detects hybrid topology (P-cores + E-cores) by grouping CPUs by their maximum
/// cpufreq frequency. Returns `None` if not hybrid or unavailable.
#[cfg(target_os = "linux")]
fn detect_hybrid_cores(logical: usize) -> Option<String> {
    hybrid_cores_in(
        std::path::Path::new("/sys/devices/system/cpu/cpufreq"),
        logical,
    )
}

/// The reading half of [`detect_hybrid_cores`], against any cpufreq directory so tests can
/// use a fixture tree.
///
/// Two costs are avoided, since a 32-thread machine made this the slowest part of the `CPU`
/// field (~0.75 ms; v0.20.3):
/// - cpufreq policies partition the CPUs, so when there are as many policies as logical
///   CPUs each covers exactly one, and `affected_cpus` need not be read — half the reads on
///   the common per-CPU-policy x86 layout.
/// - Only exactly two frequency tiers mean hybrid, so the scan stops at a third.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hybrid_cores_in(cpufreq: &std::path::Path, logical: usize) -> Option<String> {
    use std::collections::HashMap;
    use std::fs;

    let policies: Vec<std::path::PathBuf> = fs::read_dir(cpufreq)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    let one_cpu_each = policies.len() == logical;

    // Map max_freq -> number of CPUs in the policies at that frequency.
    let mut freq_to_count: HashMap<u64, usize> = HashMap::new();
    let mut total_accounted = 0usize;
    for path in &policies {
        let max_freq: u64 = fs::read_to_string(path.join("cpuinfo_max_freq"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        let count = if one_cpu_each {
            1
        } else {
            fs::read_to_string(path.join("affected_cpus"))
                .ok()?
                .split_whitespace()
                .count()
        };
        *freq_to_count.entry(max_freq).or_insert(0) += count;
        total_accounted += count;
        if freq_to_count.len() > 2 {
            return None;
        }
    }
    hybrid_label(&freq_to_count, total_accounted, logical)
}

/// `"NP + ME / KT"` when exactly two frequency tiers account for every logical CPU; the
/// higher tier is the performance cores.
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
fn hybrid_label(
    freq_to_count: &std::collections::HashMap<u64, usize>,
    total_accounted: usize,
    logical: usize,
) -> Option<String> {
    if freq_to_count.len() != 2 || total_accounted != logical {
        return None;
    }
    let mut tiers: Vec<(u64, usize)> = freq_to_count.iter().map(|(f, c)| (*f, *c)).collect();
    tiers.sort_by_key(|t| std::cmp::Reverse(t.0)); // highest freq first = P-cores
    Some(format!("{}P + {}E / {}T", tiers[0].1, tiers[1].1, logical))
}

/// On macOS Apple Silicon, detects P/E cores via `hw.nperflevels` and
/// `hw.perflevelN.logicalcpu` sysctls. Returns `None` on Intel Macs or if unavailable.
#[cfg(target_os = "macos")]
fn detect_macos_hybrid_cores(logical: usize) -> Option<String> {
    extern "C" {
        fn sysctlbyname(
            name: *const i8,
            oldp: *mut std::ffi::c_void,
            oldlenp: *mut usize,
            newp: *mut std::ffi::c_void,
            newlen: usize,
        ) -> i32;
    }

    let read_u32 = |key: &str| -> Option<u32> {
        let name = std::ffi::CString::new(key).ok()?;
        let mut value: u32 = 0;
        let mut size = std::mem::size_of::<u32>();
        let ret = unsafe {
            sysctlbyname(
                name.as_ptr(),
                &mut value as *mut u32 as *mut std::ffi::c_void,
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if ret == 0 {
            Some(value)
        } else {
            None
        }
    };

    // hw.nperflevels == 2 on M-series (P + E), absent or 1 on Intel
    let nlevels = read_u32("hw.nperflevels")?;
    if nlevels != 2 {
        return None;
    }

    let p_cores = read_u32("hw.perflevel0.logicalcpu")? as usize;
    let e_cores = read_u32("hw.perflevel1.logicalcpu")? as usize;

    if p_cores + e_cores != logical {
        return None;
    }

    Some(format!("{}P + {}E / {}T", p_cores, e_cores, logical))
}

/// Returns the overall `(min_khz, max_khz)` CPU frequency range.
///
/// - Linux: smallest `cpuinfo_min_freq` and largest `cpuinfo_max_freq` across `/sys/devices/system/cpu/cpufreq` policies.
/// - Windows: combines SMBIOS Type 4 (`CurrentSpeed` base and `MaxSpeed` boost) with per-core `MaxMhz` from `CallNtPowerInformation(ProcessorInformation)`.
pub fn detect_cpu_freq_range() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        use std::fs;
        let cpufreq = std::path::Path::new("/sys/devices/system/cpu/cpufreq");
        if !cpufreq.exists() {
            return None;
        }
        let mut global_min: Option<u64> = None;
        let mut global_max: Option<u64> = None;
        let Ok(policies) = fs::read_dir(cpufreq) else {
            return None;
        };
        for policy in policies.flatten() {
            let path = policy.path();
            if !path.is_dir() {
                continue;
            }
            if let Ok(s) = fs::read_to_string(path.join("cpuinfo_min_freq")) {
                if let Ok(v) = s.trim().parse::<u64>() {
                    global_min = Some(global_min.map_or(v, |m: u64| m.min(v)));
                }
            }
            if let Ok(s) = fs::read_to_string(path.join("cpuinfo_max_freq")) {
                if let Ok(v) = s.trim().parse::<u64>() {
                    global_max = Some(global_max.map_or(v, |m: u64| m.max(v)));
                }
            }
        }
        match (global_min, global_max) {
            (Some(min), Some(max)) => Some((min, max)),
            _ => None,
        }
    }
    #[cfg(target_os = "windows")]
    {
        let smbios_mhz =
            crate::memory::cached_smbios_table().and_then(crate::memory::parse_smbios_type4_speeds);
        let core_max_mhz = win_cpu::query_processor_max_mhz();
        windows_freq_range_khz(smbios_mhz, &core_max_mhz)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn detect_desktop_from_proc() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn detect_desktop_from_proc() -> Option<String> {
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

fn normalize_desktop_name(raw: &str) -> String {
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
fn parse_os_release_pretty_name(content: &str) -> Option<String> {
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
fn detect_linux_os() -> Option<String> {
    std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .ok()
        .and_then(|s| parse_os_release_pretty_name(&s))
}

/// Extract a systemd version string from a list of library filenames in `/usr/lib*/systemd`
/// (e.g. `"libsystemd-shared-259.10-1.fc44.so"` -> `"259.10-1.fc44"`).
#[cfg(any(target_os = "linux", test))]
fn parse_systemd_shared_lib_version(filenames: &[&str]) -> Option<String> {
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
fn detect_systemd_version() -> Option<String> {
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
fn is_known_init_daemon(name: &str) -> bool {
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

fn detect_init_system() -> Option<String> {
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
fn dmi_chassis_label(chassis_type: u32) -> Option<&'static str> {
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

fn detect_chassis() -> Option<String> {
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
fn parse_efi_utf16le_var(bytes: &[u8]) -> Option<String> {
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
fn parse_efi_boot_option(bytes: &[u8]) -> Option<(String, Option<String>)> {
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
fn format_efi_bootmgr(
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
fn detect_efi_bootmgr() -> Option<String> {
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

fn detect_bootmgr() -> Option<String> {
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
fn detect_login_manager() -> Option<String> {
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
fn format_windows_logon_ui(version: Option<String>) -> String {
    match version {
        Some(v) => format!("Logon User Interface {v}"),
        None => "Logon User Interface".to_string(),
    }
}

/// Reads the `VS_FIXEDFILEINFO` product version of `C:\Windows\System32\LogonUI.exe` via
/// `version.dll`.
#[cfg(target_os = "windows")]
fn windows_logon_ui_version() -> Option<String> {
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
const LOGINWINDOW_PLIST: &str = "/System/Library/CoreServices/loginwindow.app/Contents/Info.plist";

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
fn parse_plist_string(xml: &str, key: &str) -> Option<String> {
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
fn format_login_window(version: Option<String>) -> String {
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
fn login_manager_from_unit(unit: &str) -> Option<String> {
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
fn detect_brightness() -> Option<String> {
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
fn windows_display_brightness_level(policy: u8, ac: u8, dc: u8) -> u8 {
    if policy == 1 {
        ac
    } else {
        dc
    }
}

/// Queries the internal laptop display brightness (`0..=100`) on Windows via `\\.\LCD` and
/// `IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS`.
#[cfg(target_os = "windows")]
fn windows_lcd_brightness() -> Option<u8> {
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
fn brightness_percent(cur: u64, max: u64) -> Option<String> {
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
fn detect_power_adapter() -> Option<String> {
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
fn windows_power_adapter_status(ac_line_status: u8, battery_flag: u8) -> Option<String> {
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
fn format_power_adapter_watts(watts: i64) -> String {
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
fn format_power_adapter(name: &str, online: &str) -> String {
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
fn detect_tpm() -> Option<String> {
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
fn format_tpm_version(major: &str) -> Option<String> {
    match major.trim() {
        "1" => Some("1.2".to_string()),
        "2" => Some("2.0".to_string()),
        _ => None,
    }
}

/// Formats the macOS release string with its marketing codename and build number
/// (e.g. `"macOS Golden Gate 27.2 (26B123)"` or `"macOS Sequoia 15.4 (24E248)"`).
#[cfg(any(target_os = "macos", test))]
pub fn format_macos_os(os_version: Option<&str>, build: Option<&str>) -> Option<String> {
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

/// Formats used and total memory/swap bytes as `"X.Y / Z.W GB (P%)"`.
pub fn format_memory_usage(used_bytes: u64, total_bytes: u64) -> String {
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
pub fn format_logical_disk(mount: &str, total_bytes: u64, avail_bytes: u64, fs: &str) -> String {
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
pub fn parse_embedded_launchd_version(bytes: &[u8]) -> Option<String> {
    const KEY: &[u8] = b"<key>CFBundleShortVersionString</key>";
    let pos = bytes.windows(KEY.len()).position(|w| w == KEY)?;
    let window_end = (pos + 256).min(bytes.len());
    let snippet = String::from_utf8_lossy(&bytes[pos..window_end]);
    parse_plist_string(&snippet, "CFBundleShortVersionString")
}

/// Classifies a Mac's chassis type from `IODeviceTree` properties (`product-name`,
/// `product-description`, `model`, and `builtin-battery`).
#[cfg(any(target_os = "macos", test))]
pub fn classify_macos_chassis(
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
pub fn parse_editor_version_output(editor_name: &str, stdout: &str) -> Option<String> {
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
fn resolve_editor(raw: &str) -> Option<String> {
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

/// Windows CPU-usage sampling via `GetSystemTimes`, `GetProcessTimes`, and Job Object
/// accounting (`kernel32`, default-linked).
///
/// Replaces the per-run 200 ms sleep sysinfo needs for a usage delta: two samples are
/// diffed across the existing concurrent-probe window instead, so no sleep is added, and
/// retch's own process + child-process CPU time is subtracted via [`own_cpu_time`].
#[cfg(target_os = "windows")]
mod win_cpu {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::OnceLock;
    use std::time::Duration;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn ticks(&self) -> u64 {
            ((self.high as u64) << 32) | self.low as u64
        }
    }

    /// `SYSTEMTIME` (`minwinbase.h`, 16 bytes).
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct SystemTime {
        pub w_year: u16,
        pub w_month: u16,
        #[allow(dead_code)]
        pub w_day_of_week: u16,
        pub w_day: u16,
        pub w_hour: u16,
        pub w_minute: u16,
        pub w_second: u16,
        #[allow(dead_code)]
        pub w_milliseconds: u16,
    }

    /// `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION` (`winnt.h`, 48 bytes).
    #[repr(C)]
    struct JobObjectBasicAccountingInformation {
        total_user_time: i64,
        total_kernel_time: i64,
        this_period_total_user_time: i64,
        this_period_total_kernel_time: i64,
        total_page_fault_count: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }

    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS: i32 = 1;
    pub const RELATION_PROCESSOR_CORE: u32 = 0;
    pub const RELATION_CACHE: u32 = 2;
    const PROCESSOR_INFORMATION_LEVEL: i32 = 11;

    /// `PROCESSOR_POWER_INFORMATION` (`ntpoapi.h`, 24 bytes per logical processor).
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ProcessorPowerInformation {
        number: u32,
        max_mhz: u32,
        current_mhz: u32,
        mhz_limit: u32,
        max_idle_state: u32,
        current_idle_state: u32,
    }

    extern "system" {
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> *mut c_void;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn QueryInformationJobObject(
            job: *mut c_void,
            info_class: i32,
            info: *mut c_void,
            info_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn CloseHandle(object: *mut c_void) -> i32;
        fn GetLogicalProcessorInformationEx(
            relationship_type: u32,
            buffer: *mut u8,
            returned_length: *mut u32,
        ) -> i32;
        fn FileTimeToSystemTime(file_time: *const FileTime, system_time: *mut SystemTime) -> i32;
        fn SystemTimeToTzSpecificLocalTime(
            time_zone_info: *const c_void,
            universal_time: *const SystemTime,
            local_time: *mut SystemTime,
        ) -> i32;
    }

    #[link(name = "powrprof")]
    extern "system" {
        fn CallNtPowerInformation(
            information_level: i32,
            input_buffer: *const c_void,
            input_buffer_length: u32,
            output_buffer: *mut c_void,
            output_buffer_length: u32,
        ) -> i32;
    }

    /// Queries `GetLogicalProcessorInformationEx` for `relationship_type` (`RELATION_PROCESSOR_CORE`
    /// or `RELATION_CACHE`) and returns the raw variable-length record buffer.
    pub fn query_logical_processor_info_ex(relationship_type: u32) -> Option<Vec<u8>> {
        let mut len: u32 = 0;
        // SAFETY: passing a null buffer and zero length queries the required buffer size in `len`.
        unsafe {
            GetLogicalProcessorInformationEx(relationship_type, ptr::null_mut(), &mut len);
        }
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        // SAFETY: `buf` is allocated to `len` bytes and writable for the duration of the call.
        let ok = unsafe {
            GetLogicalProcessorInformationEx(relationship_type, buf.as_mut_ptr(), &mut len)
        };
        if ok == 0 || (len as usize) > buf.len() {
            return None;
        }
        buf.truncate(len as usize);
        Some(buf)
    }

    /// Queries per-logical-processor nominal `MaxMhz` values via
    /// `CallNtPowerInformation(ProcessorInformation)`.
    pub fn query_processor_max_mhz() -> Vec<u32> {
        let count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(64);
        let mut infos = vec![ProcessorPowerInformation::default(); count];
        let out_bytes = (infos.len() * std::mem::size_of::<ProcessorPowerInformation>()) as u32;
        // SAFETY: `infos` is a contiguous writable buffer of `out_bytes` bytes.
        let status = unsafe {
            CallNtPowerInformation(
                PROCESSOR_INFORMATION_LEVEL,
                ptr::null(),
                0,
                infos.as_mut_ptr() as *mut c_void,
                out_bytes,
            )
        };
        if status != 0 {
            return Vec::new();
        }
        infos
            .into_iter()
            .map(|p| p.max_mhz)
            .filter(|&m| m > 0)
            .collect()
    }

    static SELF_JOB: OnceLock<Option<usize>> = OnceLock::new();

    /// Attaches the current process to an anonymous Win32 Job Object so kernel accounting
    /// automatically accumulates CPU time across `retch.exe` and any child processes it
    /// spawns (the Windows equivalent of `RUSAGE_SELF + RUSAGE_CHILDREN`).
    fn self_job_handle() -> Option<*mut c_void> {
        let addr = *SELF_JOB.get_or_init(|| {
            // SAFETY: creates an unnamed, default-security Job Object and assigns this
            // process to it; Windows 8+ supports nested jobs when launched inside an
            // existing terminal/shell job.
            unsafe {
                let job = CreateJobObjectW(ptr::null_mut(), ptr::null());
                if job.is_null() {
                    return None;
                }
                if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(job as usize)
            }
        });
        addr.map(|a| a as *mut c_void)
    }

    /// Cumulative CPU time (user + kernel) consumed by this process and its child processes.
    pub fn own_cpu_time() -> Duration {
        let mut proc_ticks = 0u64;
        let mut creation = FileTime { low: 0, high: 0 };
        let mut exit = FileTime { low: 0, high: 0 };
        let mut kernel = FileTime { low: 0, high: 0 };
        let mut user = FileTime { low: 0, high: 0 };
        // SAFETY: `GetCurrentProcess()` returns the pseudo-handle `-1`, and all four
        // `FILETIME` out-pointers are valid and writable.
        if unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } != 0
        {
            proc_ticks = kernel.ticks().saturating_add(user.ticks());
        }

        if let Some(job) = self_job_handle() {
            let mut acct = JobObjectBasicAccountingInformation {
                total_user_time: 0,
                total_kernel_time: 0,
                this_period_total_user_time: 0,
                this_period_total_kernel_time: 0,
                total_page_fault_count: 0,
                total_processes: 0,
                active_processes: 0,
                total_terminated_processes: 0,
            };
            let mut ret_len = 0u32;
            // SAFETY: `job` is a live job handle and `acct` is a writable
            // `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION` struct.
            if unsafe {
                QueryInformationJobObject(
                    job,
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS,
                    &mut acct as *mut JobObjectBasicAccountingInformation as *mut c_void,
                    std::mem::size_of::<JobObjectBasicAccountingInformation>() as u32,
                    &mut ret_len,
                )
            } != 0
            {
                let job_ticks = (acct.total_user_time.max(0) as u64)
                    .saturating_add(acct.total_kernel_time.max(0) as u64);
                proc_ticks = super::combine_own_cpu_ticks(proc_ticks, Some(job_ticks));
            }
        }

        Duration::from_nanos(proc_ticks.saturating_mul(100))
    }

    /// Cumulative `(idle, kernel, user)` CPU ticks (100 ns units). `kernel` includes idle,
    /// per the Win32 contract. `None` if the call fails.
    pub fn sample() -> Option<(u64, u64, u64)> {
        let mut idle = FileTime { low: 0, high: 0 };
        let mut kernel = FileTime { low: 0, high: 0 };
        let mut user = FileTime { low: 0, high: 0 };
        // SAFETY: three valid, writable FILETIME out-parameters.
        let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
        if ok == 0 {
            None
        } else {
            Some((idle.ticks(), kernel.ticks(), user.ticks()))
        }
    }

    /// System-wide CPU busy percentage between two `sample()` snapshots. Because `kernel`
    /// includes idle, `total = Δkernel + Δuser` and `busy = total − Δidle`.
    pub fn usage_percent(s0: (u64, u64, u64), s1: (u64, u64, u64)) -> f32 {
        let idle = s1.0.saturating_sub(s0.0);
        let kernel = s1.1.saturating_sub(s0.1);
        let user = s1.2.saturating_sub(s0.2);
        let total = kernel + user;
        if total == 0 {
            0.0
        } else {
            (100.0 * total.saturating_sub(idle) as f64 / total as f64) as f32
        }
    }

    /// Converts a Unix epoch timestamp (seconds since `1970-01-01T00:00:00Z`) to a local
    /// `SYSTEMTIME` using the active Windows time zone rules.
    pub fn unix_secs_to_local_system_time(unix_secs: u64) -> Option<SystemTime> {
        // Windows FILETIME counts 100 ns intervals since 1601-01-01T00:00:00Z
        // (11,644,473,600 seconds before the Unix epoch).
        let ticks = unix_secs
            .checked_add(11_644_473_600)?
            .checked_mul(10_000_000)?;
        let ft = FileTime {
            low: ticks as u32,
            high: (ticks >> 32) as u32,
        };
        let mut utc_st = SystemTime::default();
        // SAFETY: `ft` is a valid `FILETIME`, and `utc_st` is a valid writable `SYSTEMTIME`.
        if unsafe { FileTimeToSystemTime(&ft, &mut utc_st) } == 0 {
            return None;
        }
        let mut local_st = SystemTime::default();
        // SAFETY: `ptr::null()` selects the active local time zone; `utc_st` and `local_st`
        // are valid `SYSTEMTIME` structs.
        if unsafe { SystemTimeToTzSpecificLocalTime(ptr::null(), &utc_st, &mut local_st) } == 0 {
            return None;
        }
        Some(local_st)
    }

    #[cfg(test)]
    mod layout {
        use std::mem::size_of;

        // Two u32 FILETIME words = 8 bytes; the ticks() reader depends on this.
        #[test]
        fn filetime_size() {
            assert_eq!(size_of::<super::FileTime>(), 8);
            assert_eq!(size_of::<super::SystemTime>(), 16);
            assert_eq!(size_of::<super::JobObjectBasicAccountingInformation>(), 48);
            assert_eq!(size_of::<super::ProcessorPowerInformation>(), 24);
        }
    }
}

/// Converts a proleptic Gregorian civil date-time to seconds since `1970-01-01T00:00:00`
/// using Howard Hinnant's `days_from_civil` formula.
///
/// Used purely to recover the UTC offset `local_secs - utc_epoch_secs` from the OS's
/// local-time breakdown without pulling in a full date-time crate.
#[cfg(any(unix, target_os = "windows", test))]
fn civil_to_epoch_secs(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec.min(59)))
}

/// Local calendar breakdown paired with the original Unix epoch seconds.
struct LocalCivilTime {
    epoch_secs: i64,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
}

/// Formats a UTC `epoch_secs` and its local civil breakdown using configurable date-time
/// (`"T"` or `" "`) and timezone-offset (`""` or `" "`) separators, returning `None` if fields
/// are out of range or the derived UTC offset exceeds ±24 hours.
fn format_local_offset_timestamp(
    t: LocalCivilTime,
    date_time_sep: &str,
    offset_sep: &str,
) -> Option<String> {
    if !(0..=9999).contains(&t.year) {
        return None;
    }
    let clamped_sec = t.sec.min(59);
    let local_secs = civil_to_epoch_secs(t.year, t.month, t.day, t.hour, t.min, clamped_sec)?;
    let offset_secs = local_secs.checked_sub(t.epoch_secs)?;
    if offset_secs.abs() >= 86_400 {
        return None;
    }
    let sign = if offset_secs >= 0 { '+' } else { '-' };
    let abs_off = offset_secs.unsigned_abs();
    let off_hours = abs_off / 3_600;
    let off_mins = (abs_off / 60) % 60;
    Some(format!(
        "{:04}-{:02}-{:02}{date_time_sep}{:02}:{:02}:{clamped_sec:02}{offset_sep}{sign}{off_hours:02}:{off_mins:02}",
        t.year, t.month, t.day, t.hour, t.min
    ))
}

/// Formats a UTC `epoch_secs` and its local civil breakdown as ISO 8601
/// (`YYYY-MM-DDTHH:MM:SS±HH:MM`), returning `None` if fields are out of range or the derived
/// UTC offset exceeds ±24 hours.
#[cfg(test)]
fn format_local_iso8601(
    epoch_secs: i64,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<String> {
    format_local_offset_timestamp(
        LocalCivilTime {
            epoch_secs,
            year,
            month,
            day,
            hour,
            min,
            sec,
        },
        "T",
        "",
    )
}

/// Resolves local calendar components for `unix_secs` using the OS time zone database
/// (`localtime_r` on Unix, `SystemTimeToTzSpecificLocalTime` on Windows).
fn local_time_parts(unix_secs: u64) -> Option<LocalCivilTime> {
    #[cfg(unix)]
    {
        let epoch_secs = i64::try_from(unix_secs).ok()?;
        let t = libc::time_t::try_from(unix_secs).ok()?;
        // SAFETY: `libc::tm` is a C struct of integers and pointers for which an all-zero
        // bit pattern is valid prior to `localtime_r` initializing every field.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: `t` is a valid `time_t` value and `tm` is a writable `libc::tm` struct.
        let res = unsafe { libc::localtime_r(&t, &mut tm) };
        if res.is_null() {
            return None;
        }
        let year = tm.tm_year.checked_add(1900)?;
        let month = u32::try_from(tm.tm_mon.checked_add(1)?).ok()?;
        let day = u32::try_from(tm.tm_mday).ok()?;
        let hour = u32::try_from(tm.tm_hour).ok()?;
        let min = u32::try_from(tm.tm_min).ok()?;
        let sec = u32::try_from(tm.tm_sec).ok()?;
        Some(LocalCivilTime {
            epoch_secs,
            year,
            month,
            day,
            hour,
            min,
            sec,
        })
    }
    #[cfg(target_os = "windows")]
    {
        let epoch_secs = i64::try_from(unix_secs).ok()?;
        let st = win_cpu::unix_secs_to_local_system_time(unix_secs)?;
        Some(LocalCivilTime {
            epoch_secs,
            year: i32::from(st.w_year),
            month: u32::from(st.w_month),
            day: u32::from(st.w_day),
            hour: u32::from(st.w_hour),
            min: u32::from(st.w_minute),
            sec: u32::from(st.w_second),
        })
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = unix_secs;
        None
    }
}

/// Converts a Unix epoch `boot_timestamp` into an ISO 8601 local timestamp.
fn format_boot_time_opt(boot_timestamp: u64) -> Option<String> {
    format_local_offset_timestamp(local_time_parts(boot_timestamp)?, "T", "")
}

/// Formats `unix_secs` as local date and time (`YYYY-MM-DD HH:MM:SS ±HH:MM`).
fn format_local_datetime(unix_secs: u64) -> Option<String> {
    format_local_offset_timestamp(local_time_parts(unix_secs)?, " ", " ")
}

/// Formats process resident memory in binary IEC units (`GiB`, `MiB`, `KiB`, `B`).
fn format_process_memory(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Sorts `(name, pid, cpu_percent, memory_bytes)` descending by CPU then memory (tie-breaking
/// ascending by PID) and formats the top `limit` entries.
fn format_top_processes(entries: &[(String, u32, f32, u64)], limit: usize) -> Vec<String> {
    let mut ranked: Vec<&(String, u32, f32, u64)> = entries.iter().collect();
    ranked.sort_by(|a, b| {
        b.2.total_cmp(&a.2)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.1.cmp(&b.1))
    });
    ranked
        .into_iter()
        .take(limit)
        .map(|(name, pid, cpu, mem)| {
            let clean_cpu = if cpu.is_finite() { cpu.max(0.0) } else { 0.0 };
            format!(
                "{name} ({pid}) - {clean_cpu:.1}% CPU, {}",
                format_process_memory(*mem)
            )
        })
        .collect()
}

/// Formats a Unix epoch `boot_timestamp` as local ISO 8601 (`YYYY-MM-DDTHH:MM:SS±HH:MM`),
/// falling back to the raw decimal timestamp if conversion fails.
fn format_boot_time(boot_timestamp: u64) -> String {
    format_boot_time_opt(boot_timestamp).unwrap_or_else(|| boot_timestamp.to_string())
}

#[cfg(test)]
mod tests {

    /// Builds a fake cpufreq tree: one `policyN` per `(max_freq, affected)` entry, where
    /// `affected: None` writes no `affected_cpus` file at all.
    fn fake_cpufreq(name: &str, policies: &[(u64, Option<&str>)]) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("retch-cpufreq-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (i, (freq, affected)) in policies.iter().enumerate() {
            let dir = root.join(format!("policy{i}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("cpuinfo_max_freq"), format!("{freq}\n")).unwrap();
            if let Some(a) = affected {
                std::fs::write(dir.join("affected_cpus"), a).unwrap();
            }
        }
        root
    }

    #[test]
    fn hybrid_per_cpu_policies_need_no_affected_cpus() {
        // 4 P-cores at 5 GHz, 8 E-cores at 3.8 GHz, one policy per CPU, and no
        // `affected_cpus` files: the count must come from the policy count alone.
        let mut p: Vec<(u64, Option<&str>)> = vec![(5_000_000, None); 4];
        p.extend(vec![(3_800_000, None); 8]);
        let root = fake_cpufreq("percpu", &p);
        assert_eq!(hybrid_cores_in(&root, 12).as_deref(), Some("4P + 8E / 12T"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hybrid_cluster_policies_still_read_affected_cpus() {
        // big.LITTLE style: cluster policies, deliberately unequal in size so a P/E swap
        // cannot produce the same string.
        let root = fake_cpufreq(
            "cluster",
            &[
                (2_400_000, Some("0 1\n")),
                (1_800_000, Some("2 3 4 5 6 7\n")),
            ],
        );
        assert_eq!(hybrid_cores_in(&root, 8).as_deref(), Some("2P + 6E / 8T"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hybrid_is_none_for_one_or_three_tiers() {
        let one = fake_cpufreq("one", &[(3_000_000, None); 8]);
        assert_eq!(
            hybrid_cores_in(&one, 8),
            None,
            "a single tier is not hybrid"
        );
        let _ = std::fs::remove_dir_all(&one);
        let three = fake_cpufreq(
            "three",
            &[(3_000_000, None), (2_000_000, None), (1_000_000, None)],
        );
        assert_eq!(hybrid_cores_in(&three, 3), None, "three tiers are not P/E");
        let _ = std::fs::remove_dir_all(&three);
    }

    #[test]
    fn hybrid_is_none_when_policies_do_not_cover_every_cpu() {
        let root = fake_cpufreq(
            "partial",
            &[(5_000_000, Some("0 1\n")), (3_000_000, Some("2\n"))],
        );
        assert_eq!(hybrid_cores_in(&root, 8), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn remaining_wait_covers_only_what_the_work_in_between_did_not() {
        use std::time::Duration;
        let ms = Duration::from_millis;
        assert_eq!(remaining_wait(ms(200), ms(0)), ms(200), "nothing elapsed");
        assert_eq!(remaining_wait(ms(200), ms(157)), ms(43), "the remainder");
        assert_eq!(remaining_wait(ms(200), ms(200)), ms(0), "exactly spent");
        // The `--long` case this exists for: a 237 ms scope already covers the interval,
        // so the old fixed 200 ms sleep after it was entirely wasted.
        assert_eq!(
            remaining_wait(ms(200), ms(237)),
            ms(0),
            "overspent, no wait"
        );
    }

    #[test]
    fn exclude_own_usage_removes_retchs_share_of_the_machine() {
        use std::time::Duration;
        let ms = Duration::from_millis;
        // 100 ms of retch CPU over a 200 ms window on 4 CPUs is 12.5% of the machine.
        assert!((exclude_own_usage(20.0, ms(100), ms(200), 4) - 7.5).abs() < 1e-4);
        // The same work is a far smaller share of a 32-thread machine: 1.5625%.
        assert!((exclude_own_usage(3.0, ms(100), ms(200), 32) - 1.4375).abs() < 1e-4);
        // No own time, nothing removed.
        assert_eq!(exclude_own_usage(5.0, ms(0), ms(200), 8), 5.0);
    }

    #[test]
    fn exclude_own_usage_never_goes_negative_or_divides_by_zero() {
        use std::time::Duration;
        let ms = Duration::from_millis;
        assert_eq!(exclude_own_usage(1.0, ms(100), ms(200), 4), 0.0, "clamped");
        assert_eq!(
            exclude_own_usage(5.0, ms(10), ms(0), 4),
            5.0,
            "empty window"
        );
        assert_eq!(exclude_own_usage(5.0, ms(10), ms(200), 0), 5.0, "no CPUs");
    }

    /// Mixing process-lifetime ticks with job ticks via `max` at each snapshot drops
    /// child-process CPU from the later delta. A job reading, even zero, must win.
    #[test]
    fn combine_own_cpu_ticks_uses_job_clock_alone() {
        assert_eq!(super::combine_own_cpu_ticks(1000, None), 1000);
        assert_eq!(super::combine_own_cpu_ticks(1000, Some(0)), 0);
        assert_eq!(super::combine_own_cpu_ticks(1050, Some(250)), 250);
        let t0 = super::combine_own_cpu_ticks(1000, Some(0));
        let t1 = super::combine_own_cpu_ticks(1050, Some(250));
        assert_eq!(t1.saturating_sub(t0), 250, "job delta includes children");
        let (proc0, job0, proc1, job1) = (1000u64, 0u64, 1050u64, 250u64);
        let old0 = proc0.max(job0);
        let old1 = proc1.max(job1);
        assert_eq!(
            old1.saturating_sub(old0),
            50,
            "the max() mix that Bugbot caught"
        );
    }

    /// `own_cpu_time` must actually move when this process burns CPU — a getrusage /
    /// GetProcessTimes call that silently returned zero would make the correction a no-op.
    #[test]
    fn own_cpu_time_counts_work_done_by_this_process() {
        let before = own_cpu_time();
        let t = std::time::Instant::now();
        let mut x: u64 = 0;
        while t.elapsed() < std::time::Duration::from_millis(50) {
            x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
        let used = own_cpu_time().saturating_sub(before);
        assert!(
            used >= std::time::Duration::from_millis(15),
            "50 ms of busy work registered as {used:?}"
        );
    }

    #[test]
    fn windows_helpers_format_logon_brightness_and_power_adapter() {
        assert_eq!(
            super::format_windows_logon_ui(Some("10.0.26100.9549".to_string())),
            "Logon User Interface 10.0.26100.9549"
        );
        assert_eq!(super::format_windows_logon_ui(None), "Logon User Interface");
        assert_eq!(super::windows_display_brightness_level(1, 90, 60), 90);
        assert_eq!(super::windows_display_brightness_level(2, 90, 60), 60);
        assert_eq!(
            super::windows_power_adapter_status(1, 1).as_deref(),
            Some("AC (connected)")
        );
        assert_eq!(
            super::windows_power_adapter_status(0, 1).as_deref(),
            Some("AC (not connected)")
        );
        assert_eq!(super::windows_power_adapter_status(1, 128), None);
        assert_eq!(super::windows_power_adapter_status(1, 255), None);
    }

    #[test]
    fn resolve_current_user_handles_unix_windows_and_blank_env() {
        assert_eq!(
            super::resolve_current_user(Some("alice"), Some("logname"), Some("WIN"), false),
            Some("alice".to_string())
        );
        assert_eq!(
            super::resolve_current_user(Some("  "), Some("logname"), None, false),
            Some("logname".to_string())
        );
        assert_eq!(
            super::resolve_current_user(Some("unix"), Some("logname"), Some("winuser"), true),
            Some("winuser".to_string())
        );
        assert_eq!(
            super::resolve_current_user(Some("fallback"), None, Some(""), true),
            Some("fallback".to_string())
        );
        assert_eq!(
            super::resolve_current_user(Some("   "), Some(""), Some("\t"), false),
            None
        );
    }

    /// `cpu-usage` requested on its own has no probes to overlap with, so the run must
    /// still span the full minimum interval — a shorter one would diff two samples taken
    /// almost together and report noise. Guards against the wait being computed from the
    /// wrong starting point, or skipped.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn cpu_usage_alone_still_waits_out_the_minimum_interval() {
        let opts = CollectOptions {
            fields: Some(vec!["cpu-usage".to_string()]),
            ..Default::default()
        };
        let t0 = std::time::Instant::now();
        let _ = SystemInfo::collect(opts).expect("collect");
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL,
            "cpu-usage alone took {elapsed:?}, under sysinfo's {:?} minimum",
            sysinfo::MINIMUM_CPU_UPDATE_INTERVAL
        );
    }

    #[test]
    fn cpu_refresh_kind_is_none_unless_freq_or_usage_needs_sys() {
        // Plain `cpu` no longer loads the list into `sys`; its probe reads its own.
        assert!(cpu_refresh_kind(false, false).is_none());
    }

    #[test]
    fn cpu_refresh_kind_for_plain_cpu_asks_for_neither_flag() {
        // Brand and core count come from the static CPU list. Asking for frequency here
        // is what made every `--short` run pay ~195 ms of performance-counter setup on
        // Windows for a field it does not display.
        let kind = own_cpu_refresh_kind();
        assert!(!kind.frequency(), "plain `cpu` must not request frequency");
        assert!(!kind.usage(), "plain `cpu` must not request cpu usage");
    }

    #[test]
    fn cpu_refresh_kind_asks_for_frequency_only_for_cpu_freq() {
        let kind = cpu_refresh_kind(true, false).expect("cpu-freq selected");
        assert!(
            kind.frequency(),
            "`cpu-freq` reads Cpu::frequency() and must request it"
        );
    }

    #[test]
    fn cpu_refresh_kind_asks_for_usage_only_off_windows() {
        let kind = cpu_refresh_kind(false, true).expect("cpu-usage selected");
        if cfg!(target_os = "windows") {
            // The Windows arm diffs its own GetSystemTimes samples and never reads
            // sysinfo's counters, so priming them would be unread cost.
            assert!(!kind.usage());
        } else {
            // The Unix arm deltas against this baseline; without it the reading is zero.
            assert!(kind.usage());
        }
        assert!(!kind.frequency(), "cpu-usage must not drag in frequency");
    }

    fn collect_fields(fields: &[&str]) -> SystemInfo {
        SystemInfo::collect(CollectOptions {
            fields: Some(fields.iter().map(|f| f.to_string()).collect()),
            ..Default::default()
        })
        .expect("collect")
    }

    /// `cpu` is filled by two different paths since v0.20.4 — its own probe when `sys` has
    /// no CPU list, `sys` when `cpu-freq` loaded one — and both must give the same name
    /// and a real core string. A path that forgot to fill a value would show here as an
    /// empty name or zero cores.
    #[test]
    fn cpu_fields_are_the_same_whichever_path_fills_them() {
        let alone = collect_fields(&["cpu"]);
        let with_freq = collect_fields(&["cpu", "cpu-freq"]);
        assert!(!alone.cpu.is_empty(), "name read by the probe itself");
        assert!(
            alone.cpu_cores > 0,
            "logical count read by the probe itself"
        );
        assert!(!alone.cpu_core_info.is_empty());
        assert_eq!(alone.cpu, with_freq.cpu, "same name from either path");
        assert_eq!(alone.cpu_cores, with_freq.cpu_cores);
        assert_eq!(alone.cpu_core_info, with_freq.cpu_core_info);
    }

    /// The concurrent split (hybrid on one thread, physical count on another, joined
    /// afterwards) must produce exactly what the public `format_cpu_cores` does.
    #[test]
    fn cpu_core_string_matches_format_cpu_cores() {
        let info = collect_fields(&["cpu"]);
        assert_eq!(
            info.cpu_core_info,
            format_cpu_cores(info.cpu_cores, System::physical_core_count().ok())
        );
    }

    /// The Windows fallback source must exist and hold a name on real Windows machines —
    /// including the ARM64 runner, where sysinfo's own brand is always empty.
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_registry_has_a_cpu_name() {
        let name = windows_cpu_name();
        assert!(
            name.as_deref().is_some_and(|n| !n.is_empty()),
            "ProcessorNameString missing: {name:?}"
        );
    }

    #[test]
    fn cpu_fields_stay_empty_when_cpu_is_not_requested() {
        let info = collect_fields(&["os"]);
        assert!(info.cpu.is_empty());
        assert_eq!(info.cpu_cores, 0);
        assert!(info.cpu_core_info.is_empty());
    }

    #[test]
    fn sort_temps_puts_cpu_and_core_first() {
        let mut temps = vec![
            "nvme: 40°C".into(),
            "CPU: 55°C".into(),
            "wifi: 30°C".into(),
            "Core 0: 54°C".into(),
        ];
        sort_temps_cpu_first(&mut temps);
        assert!(
            is_cpu_temp(&temps[0]) && is_cpu_temp(&temps[1]),
            "CPU/core lines first: {temps:?}"
        );
        assert!(!is_cpu_temp(&temps[2]) && !is_cpu_temp(&temps[3]));
    }

    #[test]
    fn temp_and_wm_stay_empty_when_not_requested() {
        let info = collect_fields(&["os"]);
        assert!(info.temps.is_empty());
        assert!(info.wm.is_none());
    }

    /// Sensor labels only: live readings move by a degree between two hwmon walks,
    /// and sysinfo's enumeration order is not stable, so comparing the formatted
    /// lines would flake (seen as `mt7925` 43 vs 45 °C and a reshuffled nvme list).
    fn temp_sensor_labels(temps: &[String]) -> std::collections::BTreeSet<&str> {
        temps
            .iter()
            .map(|line| line.split_once(':').map(|(n, _)| n).unwrap_or(line))
            .collect()
    }

    /// The concurrent `temp`/`wm` threads must still fill both fields. A join that
    /// dropped a handle would show here as empty-when-requested or a different WM.
    #[test]
    fn temp_and_wm_together_match_each_field_alone() {
        let together = collect_fields(&["temp", "wm"]);
        let temp_only = collect_fields(&["temp"]);
        let wm_only = collect_fields(&["wm"]);
        assert_eq!(
            temp_sensor_labels(&together.temps),
            temp_sensor_labels(&temp_only.temps)
        );
        assert_eq!(together.wm, wm_only.wm);
    }

    #[test]
    fn temp_unit_formats_celsius_and_fahrenheit() {
        assert_eq!(TempUnit::Celsius.format_celsius(0.0), "0°C");
        assert_eq!(TempUnit::Celsius.format_celsius(59.4), "59°C");
        assert_eq!(TempUnit::Fahrenheit.format_celsius(0.0), "32°F");
        assert_eq!(TempUnit::Fahrenheit.format_celsius(60.0), "140°F");
        assert_eq!(TempUnit::Fahrenheit.format_celsius(80.0), "176°F");
    }

    #[test]
    fn offline_and_private_skip_network_and_domain_probes() {
        let offline = SystemInfo::collect(CollectOptions {
            fields: Some(vec!["os".into(), "public-ip".into(), "weather".into()]),
            offline: true,
            ..Default::default()
        })
        .expect("offline collect");
        assert!(offline.public_ip.is_none());
        assert!(offline.weather.is_none());

        let private = SystemInfo::collect(CollectOptions {
            fields: Some(vec![
                "os".into(),
                "public-ip".into(),
                "domain".into(),
                "domain-search".into(),
                "dns".into(),
            ]),
            private: true,
            ..Default::default()
        })
        .expect("private collect");
        assert!(private.public_ip.is_none());
        assert!(private.domain.is_none());
        assert!(private.domain_search.is_empty());
        assert!(private.dns.is_empty());
    }

    #[test]
    fn load_is_probed_only_when_selected_and_never_on_windows() {
        assert!(
            !should_probe_load(false),
            "an unselected `load` must not be probed on any platform"
        );
        if cfg!(target_os = "windows") {
            assert!(
                !should_probe_load(true),
                "sysinfo's Windows load average samples every 5 s from a zeroed static,                  so it can only ever report 0.00 in a process this short-lived"
            );
        } else {
            assert!(should_probe_load(true));
        }
    }

    #[test]
    fn shell_and_terminal_each_load_the_process_list_on_their_own() {
        // Both walk the process tree from retch's own pid. Before v0.17.6 only `procs` and
        // `audio` loaded the list, so `--fields shell` alone found no tree to walk and
        // reported the shell the environment implied rather than the one running retch.
        // On Linux and macOS none of these use sysinfo's process table any more (Linux reads
        // `/proc` through `proc_tree`, macOS reads `libproc` through `macos_ffi`), so on
        // both platforms the rule inverts: the list must never be loaded.
        let expected = !cfg!(any(target_os = "linux", target_os = "macos"));
        let only = |field: &'static str| move |f: &str| f == field;
        assert_eq!(needs_process_list(only("shell")), expected, "shell alone");
        assert_eq!(
            needs_process_list(only("terminal")),
            expected,
            "terminal alone"
        );
        assert_eq!(
            needs_process_list(only("terminal-font")),
            expected,
            "terminal-font alone"
        );
        assert_eq!(
            needs_process_list(only("terminal-theme")),
            expected,
            "terminal-theme alone"
        );
        assert_eq!(needs_process_list(only("procs")), expected, "procs alone");
        assert!(
            !needs_process_list(only("wm")),
            "wm must not load sysinfo's process list on any platform"
        );
        assert!(
            !needs_process_list(|_: &str| false),
            "no consumer selected: the list must not be loaded"
        );
    }

    #[test]
    fn audio_and_the_default_mode_never_load_the_process_list() {
        // `audio` was listed as a consumer until v0.20.29 although no platform read the
        // table for it, so the default mode (which selects `audio` but not `procs`,
        // `shell` or `terminal`) paid 6.6–11.8 ms of `sys-init` on macOS for nothing.
        assert!(
            !needs_process_list(|f: &str| f == "audio"),
            "audio alone must not load the process list"
        );
        // The default mode's field set, as `src/fields.rs` defines it.
        const DEFAULT_MODE: &[&str] = &[
            "os",
            "kernel",
            "host",
            "cpu",
            "cpu-cache",
            "motherboard",
            "gpu",
            "display",
            "audio",
            "camera",
            "memory",
            "phys-mem",
            "swap",
            "load",
            "disk",
            "phys-disk",
            "net",
            "uptime",
        ];
        assert!(
            !needs_process_list(|f: &str| DEFAULT_MODE.contains(&f)),
            "the default mode must not load the process list"
        );
    }

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn test_login_manager_from_unit() {
        assert_eq!(
            login_manager_from_unit("gdm.service").as_deref(),
            Some("GDM")
        );
        assert_eq!(
            login_manager_from_unit("gdm3.service").as_deref(),
            Some("GDM")
        );
        assert_eq!(
            login_manager_from_unit("sddm.service").as_deref(),
            Some("SDDM")
        );
        assert_eq!(
            login_manager_from_unit("lightdm.service").as_deref(),
            Some("LightDM")
        );
        // Unknown manager: Title-cased, .service stripped, rest preserved.
        assert_eq!(
            login_manager_from_unit("emptty.service").as_deref(),
            Some("Emptty")
        );
        // No .service suffix is tolerated.
        assert_eq!(login_manager_from_unit("ly").as_deref(), Some("Ly"));
        // Empty / suffix-only stems yield None.
        assert_eq!(login_manager_from_unit("").as_deref(), None);
        assert_eq!(login_manager_from_unit(".service").as_deref(), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_brightness_percent() {
        assert_eq!(brightness_percent(50, 100).as_deref(), Some("50%"));
        assert_eq!(brightness_percent(100, 100).as_deref(), Some("100%"));
        assert_eq!(brightness_percent(0, 100).as_deref(), Some("0%"));
        // Rounding: 133/255 ≈ 52.16% → 52%.
        assert_eq!(brightness_percent(133, 255).as_deref(), Some("52%"));
        // Divide-by-zero guard.
        assert_eq!(brightness_percent(10, 0), None);
    }

    /// Verbatim excerpt from `/System/Library/CoreServices/loginwindow.app/Contents/
    /// Info.plist` on macOS 26 — the file is plain XML there, not a binary plist, which is
    /// what makes a dependency-free scan reasonable.
    #[test]
    fn test_parse_plist_string() {
        const PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>loginwindow</string>
	<key>CFBundleShortVersionString</key>
	<string>9.0</string>
	<key>CFBundleVersion</key>
	<string>3085.6.3</string>
</dict>
</plist>"#;
        assert_eq!(
            parse_plist_string(PLIST, "CFBundleShortVersionString").as_deref(),
            Some("9.0")
        );
        assert_eq!(
            parse_plist_string(PLIST, "CFBundleVersion").as_deref(),
            Some("3085.6.3")
        );
        // A key that is not present yields None rather than the next string in the file,
        // which is the failure mode a naive scan would have.
        assert_eq!(parse_plist_string(PLIST, "NoSuchKey"), None);
    }

    /// A key whose value is not a string must not borrow the *next* key's string.
    ///
    /// Without the intervening-`<key>` guard this returns `"unrelated"` for `Flag` — a
    /// confidently wrong version number rather than an absent one.
    #[test]
    fn test_parse_plist_string_rejects_a_non_string_value() {
        const PLIST: &str = r#"<dict>
	<key>Flag</key>
	<true/>
	<key>Other</key>
	<string>unrelated</string>
</dict>"#;
        assert_eq!(parse_plist_string(PLIST, "Flag"), None);
        assert_eq!(
            parse_plist_string(PLIST, "Other").as_deref(),
            Some("unrelated")
        );
    }

    #[test]
    fn test_format_login_window() {
        assert_eq!(format_login_window(Some("9.0".into())), "Login Window 9.0");
        // No version read: still name the manager rather than reporting nothing, since
        // macOS always has exactly one and its presence is not in doubt.
        assert_eq!(format_login_window(None), "Login Window");
    }

    #[test]
    fn test_format_power_adapter_watts() {
        assert_eq!(format_power_adapter_watts(96), "96W (connected)");
        // A non-positive wattage describes no real adapter, so the number is dropped
        // rather than printed as "0W (connected)".
        assert_eq!(format_power_adapter_watts(0), "connected");
        assert_eq!(format_power_adapter_watts(-1), "connected");
    }

    /// The macOS backlight triple is rebased onto a zero floor before being handed to the
    /// shared percentage helper. Pins that arithmetic with the values this machine
    /// actually reports, plus a nonzero-floor case the hardware here does not produce.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_backlight_triple_rebasing() {
        // Measured on an M3 Pro: value 32768, min 0, max 65536.
        let (val, min, max) = (32768i64, 0i64, 65536i64);
        assert_eq!(
            brightness_percent((val - min) as u64, (max - min) as u64).as_deref(),
            Some("50%")
        );
        // A nonzero floor must not inflate the reading: halfway between 100 and 300 is
        // 50%, not the 67% a naive value/max would give.
        assert_eq!(
            brightness_percent((200i64 - 100) as u64, (300i64 - 100) as u64).as_deref(),
            Some("50%")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_format_power_adapter() {
        assert_eq!(format_power_adapter("AC", "1"), "AC (connected)");
        assert_eq!(format_power_adapter("ADP1", "0"), "ADP1 (not connected)");
        // Missing/garbage online flag degrades to "unknown" rather than panicking.
        assert_eq!(format_power_adapter("AC", ""), "AC (unknown)");
    }

    #[test]
    fn test_format_tpm_version() {
        // The spec names are 1.2 and 2.0, so the minor part is a lookup, not "major.0".
        assert_eq!(format_tpm_version("2").as_deref(), Some("2.0"));
        assert_eq!(format_tpm_version("1").as_deref(), Some("1.2"));
        // sysfs reads carry a trailing newline.
        assert_eq!(format_tpm_version("2\n").as_deref(), Some("2.0"));
        // An unrecognised or unreadable major is reported as absent, never invented.
        assert_eq!(format_tpm_version("3"), None);
        assert_eq!(format_tpm_version(""), None);
        assert_eq!(format_tpm_version("garbage"), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_win_cpu_usage_percent() {
        use super::win_cpu::usage_percent;
        // kernel includes idle. Δidle=50, Δkernel=100 (incl. idle), Δuser=50 → total=150,
        // busy=150-50=100 → 66.67%.
        let u = usage_percent((0, 0, 0), (50, 100, 50));
        assert!((u - 66.6667).abs() < 0.01, "got {}", u);

        // Fully idle: Δidle == Δkernel, Δuser=0 → 0%.
        assert_eq!(usage_percent((0, 0, 0), (100, 100, 0)), 0.0);

        // Fully busy: no idle delta → 100%.
        assert_eq!(usage_percent((0, 0, 0), (0, 100, 100)), 100.0);

        // No time elapsed (zero total) → 0%, no divide-by-zero.
        assert_eq!(usage_percent((5, 10, 10), (5, 10, 10)), 0.0);
    }

    // NOTE: these exercise the pure fallback formatter `format_cpu_cores_plain`, not the
    // public `format_cpu_cores`. The latter first reads the *host's* real CPU topology and
    // returns a "NP + ME / KT" hybrid string on Intel P/E (and Apple Silicon) machines,
    // ignoring the passed-in counts — so calling it with fixed args is machine-dependent
    // and fails on hybrids (an i7-1360P produced "8P + 8E / 16T" for `(16, Some(8))`).
    #[test]
    fn test_format_cpu_cores_no_hyperthreading() {
        // Physical == logical: show plain "N cores"
        assert_eq!(format_cpu_cores_plain(4, Some(4)), "4 cores");
    }

    #[test]
    fn test_format_cpu_cores_hyperthreaded() {
        // Physical < logical: show "NC / NT"
        assert_eq!(format_cpu_cores_plain(16, Some(8)), "8C / 16T");
    }

    #[test]
    fn test_format_cpu_cores_unknown_physical() {
        // No physical count available: fall back to "N cores"
        assert_eq!(format_cpu_cores_plain(8, None), "8 cores");
    }

    #[test]
    fn test_format_cpu_cores_physical_equals_zero() {
        // Degenerate: physical reported as 0 — treat same as unknown
        // physical(0) < logical(8), so would print "0C / 8T"; acceptable but
        // let's confirm the branch taken
        let result = format_cpu_cores_plain(8, Some(0));
        assert!(result.contains("8"), "should mention 8 threads: {}", result);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_detect_cpu_cache_returns_some_on_linux() {
        // On a real Linux machine the sysfs cache dir exists; result should be Some
        // and contain at least one cache level label.
        if std::path::Path::new("/sys/devices/system/cpu/cpu0/cache").exists() {
            let result = detect_cpu_cache();
            assert!(result.is_some(), "expected cache info on Linux with sysfs");
            let s = result.unwrap();
            assert!(
                s.contains("L1") || s.contains("L2") || s.contains("L3"),
                "expected cache level labels, got: {}",
                s
            );
        }
    }

    #[test]
    fn test_normalize_desktop_name_known() {
        assert_eq!(normalize_desktop_name("gnome"), "GNOME");
        assert_eq!(normalize_desktop_name("GNOME"), "GNOME");
        assert_eq!(normalize_desktop_name("kde"), "KDE Plasma");
        assert_eq!(normalize_desktop_name("plasma"), "KDE Plasma");
        assert_eq!(normalize_desktop_name("KDE Plasma"), "KDE Plasma");
        assert_eq!(normalize_desktop_name("xfce"), "XFCE");
        assert_eq!(normalize_desktop_name("lxqt"), "LXQt");
        assert_eq!(normalize_desktop_name("mate"), "MATE");
        assert_eq!(normalize_desktop_name("cinnamon"), "Cinnamon");
        assert_eq!(normalize_desktop_name("e"), "Enlightenment");
    }

    #[test]
    fn test_normalize_desktop_name_unknown_lowercase() {
        // Unknown all-lowercase names get title-cased.
        assert_eq!(normalize_desktop_name("budgie"), "Budgie");
        assert_eq!(normalize_desktop_name("niri"), "Niri");
    }

    #[test]
    fn test_normalize_desktop_name_unknown_mixed() {
        // Unknown mixed-case names are preserved as-is.
        assert_eq!(normalize_desktop_name("MyDE"), "MyDE");
    }

    #[test]
    fn test_normalize_desktop_name_trims_whitespace() {
        assert_eq!(normalize_desktop_name("  gnome  "), "GNOME");
        assert_eq!(normalize_desktop_name(" niri "), "Niri");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_detect_desktop_from_proc_returns_option() {
        // Just verify it runs without panicking and returns a sane value.
        let result = detect_desktop_from_proc();
        if let Some(ref de) = result {
            assert!(!de.is_empty(), "desktop name should not be empty");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_detect_cpu_freq_range_returns_ordered_pair() {
        if std::path::Path::new("/sys/devices/system/cpu/cpufreq").exists() {
            if let Some((min, max)) = detect_cpu_freq_range() {
                assert!(
                    min <= max,
                    "min freq should be <= max freq: {} > {}",
                    min,
                    max
                );
                assert!(min > 0, "min freq should be positive");
            }
        }
    }

    #[test]
    fn test_trim_cpu_brand_strips_cpuid_padding() {
        assert_eq!(
            trim_cpu_brand("AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics  ").as_deref(),
            Some("AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics")
        );
        assert_eq!(trim_cpu_brand("   "), None);
        assert_eq!(trim_cpu_brand(""), None);
    }

    #[test]
    fn test_parse_windows_cache_records_counts_instances_and_hybrid_tiers() {
        fn make_cache_record(level: u8, cache_type: u32, size_bytes: u32) -> Vec<u8> {
            let mut rec = vec![0u8; 48];
            rec[0..4].copy_from_slice(&2u32.to_le_bytes()); // RelationCache = 2
            rec[4..8].copy_from_slice(&48u32.to_le_bytes());
            rec[8] = level;
            rec[9] = 8; // associativity
            rec[10..12].copy_from_slice(&64u16.to_le_bytes()); // line size
            rec[12..16].copy_from_slice(&size_bytes.to_le_bytes());
            rec[16..20].copy_from_slice(&cache_type.to_le_bytes());
            rec
        }

        // Simulate two cores with identical L1d (32 KB), L1i (32 KB), L2 (1 MB), and one
        // shared L3 (16 MB), deliberately out of level/type order to test sorting & counting.
        let mut buf = Vec::new();
        buf.extend(make_cache_record(3, 0, 16 * 1024 * 1024)); // L3 Unified 16M (shared)
        buf.extend(make_cache_record(1, 1, 32 * 1024)); // L1i 32K (core 0)
        buf.extend(make_cache_record(1, 2, 32 * 1024)); // L1d 32K (core 0)
        buf.extend(make_cache_record(2, 0, 1024 * 1024)); // L2 Unified 1M (core 0)
        buf.extend(make_cache_record(1, 2, 32 * 1024)); // L1d 32K (core 1)
        buf.extend(make_cache_record(1, 1, 32 * 1024)); // L1i 32K (core 1)
        buf.extend(make_cache_record(2, 0, 1024 * 1024)); // L2 Unified 1M (core 1)

        assert_eq!(
            parse_windows_cache_records(&buf).as_deref(),
            Some("L1d: 2x32K, L1i: 2x32K, L2: 2x1M, L3: 16M")
        );

        // Hybrid CPU (4 P-cores + 8 E-cores): P-cores have 48K L1d / 32K L1i / 1.25M L2,
        // E-cores have 32K L1d / 64K L1i and two 2M L2 clusters, plus one shared 18M L3.
        let mut hybrid_buf = Vec::new();
        for _ in 0..4 {
            hybrid_buf.extend(make_cache_record(1, 2, 48 * 1024));
            hybrid_buf.extend(make_cache_record(1, 1, 32 * 1024));
            hybrid_buf.extend(make_cache_record(2, 0, 1280 * 1024));
        }
        for _ in 0..8 {
            hybrid_buf.extend(make_cache_record(1, 2, 32 * 1024));
            hybrid_buf.extend(make_cache_record(1, 1, 64 * 1024));
        }
        for _ in 0..2 {
            hybrid_buf.extend(make_cache_record(2, 0, 2048 * 1024));
        }
        hybrid_buf.extend(make_cache_record(3, 0, 18432 * 1024));

        assert_eq!(
            parse_windows_cache_records(&hybrid_buf).as_deref(),
            Some("L1d: 4x48K + 8x32K, L1i: 4x32K + 8x64K, L2: 4x1.25M + 2x2M, L3: 18M")
        );
        assert_eq!(parse_windows_cache_records(&[]), None);
    }

    #[test]
    fn test_format_macos_cpu_cache_hybrid_and_homogeneous() {
        // Verbatim Apple M3 Pro (`chani`): perflevel0 (6 P-cores: 128K L1d, 192K L1i, 16M L2
        // shared across 6 cores) + perflevel1 (6 E-cores: 64K L1d, 128K L1i, 4M L2 shared
        // across 6 cores).
        let m3_pro = [
            MacosPerfLevelCache {
                physical_cpus: 6,
                logical_cpus: 6,
                l1d_bytes: Some(131_072),
                l1i_bytes: Some(196_608),
                l2_bytes: Some(16_777_216),
                cpus_per_l2: Some(6),
                l3_bytes: None,
                cpus_per_l3: None,
            },
            MacosPerfLevelCache {
                physical_cpus: 6,
                logical_cpus: 6,
                l1d_bytes: Some(65_536),
                l1i_bytes: Some(131_072),
                l2_bytes: Some(4_194_304),
                cpus_per_l2: Some(6),
                l3_bytes: None,
                cpus_per_l3: None,
            },
        ];
        assert_eq!(
            format_macos_cpu_cache(&m3_pro).as_deref(),
            Some("L1d: 6x128K + 6x64K, L1i: 6x192K + 6x128K, L2: 16M + 4M")
        );

        // Multi-cluster Apple Silicon (e.g. M3 Max: 12 P-cores across two 6-core 16M L2
        // clusters + 4 E-cores sharing one 4M L2).
        let m3_max = [
            MacosPerfLevelCache {
                physical_cpus: 12,
                logical_cpus: 12,
                l1d_bytes: Some(131_072),
                l1i_bytes: Some(196_608),
                l2_bytes: Some(16_777_216),
                cpus_per_l2: Some(6),
                l3_bytes: None,
                cpus_per_l3: None,
            },
            MacosPerfLevelCache {
                physical_cpus: 4,
                logical_cpus: 4,
                l1d_bytes: Some(65_536),
                l1i_bytes: Some(131_072),
                l2_bytes: Some(4_194_304),
                cpus_per_l2: Some(4),
                l3_bytes: None,
                cpus_per_l3: None,
            },
        ];
        assert_eq!(
            format_macos_cpu_cache(&m3_max).as_deref(),
            Some("L1d: 12x128K + 4x64K, L1i: 12x192K + 4x128K, L2: 2x16M + 4M")
        );

        // Homogeneous Intel Mac with SMT (8 physical / 16 logical, 2 threads per L2, 16 per L3).
        let intel_smt = [MacosPerfLevelCache {
            physical_cpus: 8,
            logical_cpus: 16,
            l1d_bytes: Some(32_768),
            l1i_bytes: Some(32_768),
            l2_bytes: Some(262_144),
            cpus_per_l2: Some(2),
            l3_bytes: Some(16_777_216),
            cpus_per_l3: Some(16),
        }];
        assert_eq!(
            format_macos_cpu_cache(&intel_smt).as_deref(),
            Some("L1d: 8x32K, L1i: 8x32K, L2: 8x256K, L3: 16M")
        );
    }

    #[test]
    fn test_cpu_cache_in_linux_smt_and_hybrid() {
        let root = std::env::temp_dir().join(format!("retch-cpucache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        let write_index = |cpu: u32, idx: u32, level: u32, kind: &str, size: &str, shared: &str| {
            let dir = root.join(format!("cpu{cpu}/cache/index{idx}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("level"), format!("{level}\n")).unwrap();
            std::fs::write(dir.join("type"), format!("{kind}\n")).unwrap();
            std::fs::write(dir.join("size"), format!("{size}\n")).unwrap();
            std::fs::write(dir.join("shared_cpu_list"), format!("{shared}\n")).unwrap();
        };

        // 2 SMT P-cores (cpu0..cpu3 in pairs "0-1" and "2-3") + 2 E-cores (cpu4, cpu5
        // sharing L2 "4-5"), all sharing one 18M L3 ("0-5"). Also create a non-CPU
        // directory (`cpufreq`) to ensure non-cpu<N> entries are ignored.
        std::fs::create_dir_all(root.join("cpufreq")).unwrap();
        for (core, shared_pair) in [(0u32, "0-1"), (1u32, "2-3")] {
            for thread in [core * 2, core * 2 + 1] {
                write_index(thread, 0, 1, "Data", "48K", shared_pair);
                write_index(thread, 1, 1, "Instruction", "32K", shared_pair);
                write_index(thread, 2, 2, "Unified", "1280K", shared_pair);
                write_index(thread, 3, 3, "Unified", "18M", "0-5");
            }
        }
        for e_cpu in [4u32, 5u32] {
            let own = format!("{e_cpu}");
            write_index(e_cpu, 0, 1, "Data", "32K", &own);
            write_index(e_cpu, 1, 1, "Instruction", "64K", &own);
            write_index(e_cpu, 2, 2, "Unified", "2048K", "4-5");
            write_index(e_cpu, 3, 3, "Unified", "18M", "0-5");
        }

        assert_eq!(
            cpu_cache_in(&root).as_deref(),
            Some("L1d: 2x48K + 2x32K, L1i: 2x32K + 2x64K, L2: 2x1.25M + 2M, L3: 18M")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_format_cpu_cache_entries_fractional_mib() {
        // Verbatim cache hierarchy from Intel Core i7-1260P (Alder Lake P-core, `rabban`):
        // L1d = 48K, L1i = 32K, L2 = 1280K (1.25 MiB), L3 = 18432K (18 MiB).
        // Regression test: fractional MiB caches must format with a single "M" unit
        // ("1.25M") and strip trailing decimal zeros ("1.5M", not "1.50M" or "1.50MM").
        let alder_lake = [
            (1, "Data", 48),
            (1, "Instruction", 32),
            (2, "Unified", 1280),
            (3, "Unified", 18432),
        ];
        assert_eq!(
            format_cpu_cache_entries(&alder_lake).as_deref(),
            Some("L1d: 48K, L1i: 32K, L2: 1.25M, L3: 18M")
        );

        let single_decimal = [(2, "Unified", 1536), (3, "Unified", 2560)];
        assert_eq!(
            format_cpu_cache_entries(&single_decimal).as_deref(),
            Some("L2: 1.5M, L3: 2.5M")
        );
    }

    #[test]
    fn test_parse_windows_processor_core_classes_hybrid_and_homogeneous() {
        fn make_core_record(efficiency_class: u8, mask: usize) -> Vec<u8> {
            let group_affinity_size = std::mem::size_of::<usize>() + 8;
            let rec_size = 32 + group_affinity_size;
            let mut rec = vec![0u8; rec_size];
            rec[0..4].copy_from_slice(&0u32.to_le_bytes()); // RelationProcessorCore = 0
            rec[4..8].copy_from_slice(&(rec_size as u32).to_le_bytes());
            rec[9] = efficiency_class;
            rec[30..32].copy_from_slice(&1u16.to_le_bytes()); // GroupCount = 1
            rec[32..32 + std::mem::size_of::<usize>()].copy_from_slice(&mask.to_ne_bytes());
            rec
        }

        // Hybrid CPU: 4 P-cores with SMT (2 threads each = 8T, class 1) + 8 E-cores
        // without SMT (1 thread each = 8T, class 0) => "8P + 8E / 16T".
        let mut hybrid_buf = Vec::new();
        for i in 0..4 {
            hybrid_buf.extend(make_core_record(1, 0b11 << (i * 2)));
        }
        for i in 0..8 {
            hybrid_buf.extend(make_core_record(0, 1usize << (8 + i)));
        }
        assert_eq!(
            parse_windows_processor_core_classes(&hybrid_buf, 16).as_deref(),
            Some("8P + 8E / 16T")
        );
        assert_eq!(
            parse_windows_processor_cores(&hybrid_buf),
            (16, Some(12), Some("8P + 8E / 16T".to_string()))
        );

        // Homogeneous CPU (all class 0, 8 cores × 2 threads = 16T) => None.
        let mut homo_buf = Vec::new();
        for i in 0..8 {
            homo_buf.extend(make_core_record(0, 0b11 << (i * 2)));
        }
        assert_eq!(parse_windows_processor_core_classes(&homo_buf, 16), None);
        assert_eq!(
            parse_windows_processor_cores(&homo_buf),
            (16, Some(8), None)
        );
    }

    #[test]
    fn test_windows_freq_range_khz() {
        // SMBIOS Type 4 present (3300 MHz base, 5125 MHz boost) + power info at 3300 MHz.
        assert_eq!(
            windows_freq_range_khz(Some((3300, 5125)), &[3300, 3300]),
            Some((3_300_000, 5_125_000))
        );
        // Hybrid power info with E-cores at 2600 MHz and P-cores at 3400 MHz widens the lower bound.
        assert_eq!(
            windows_freq_range_khz(Some((3400, 5200)), &[3400, 2600]),
            Some((2_600_000, 5_200_000))
        );
        // No SMBIOS (e.g. sandbox) and uniform nominal power speed => None (avoid fake equal range).
        assert_eq!(windows_freq_range_khz(None, &[3300, 3300]), None);
        // No SMBIOS, but hybrid power info has two distinct nominal speeds => Some.
        assert_eq!(
            windows_freq_range_khz(None, &[2600, 3400]),
            Some((2_600_000, 3_400_000))
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_detect_cpu_cache_returns_some_on_macos() {
        let s = detect_cpu_cache().expect("expected CPU cache info on macOS");
        assert!(
            s.contains("L1d:") && s.contains("L1i:") && s.contains("L2:"),
            "expected L1d/L1i/L2 cache labels on macOS, got: {s}"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_detect_cpu_cache_returns_some_on_windows() {
        let s = detect_cpu_cache().expect("expected CPU cache info on Windows");
        assert!(
            s.contains("L1") || s.contains("L2") || s.contains("L3"),
            "expected cache level labels, got: {s}"
        );
    }

    #[test]
    fn test_format_macos_os_and_chassis() {
        assert_eq!(
            format_macos_os(Some("27.2"), Some("26B123")).as_deref(),
            Some("macOS Golden Gate 27.2 (26B123)")
        );
        assert_eq!(
            format_macos_os(Some("26.1"), None).as_deref(),
            Some("macOS Tahoe 26.1")
        );
        assert_eq!(
            format_macos_os(Some("15.4"), Some("24E248")).as_deref(),
            Some("macOS Sequoia 15.4 (24E248)")
        );
        assert_eq!(format_macos_os(None, Some("26B123")), None);

        assert_eq!(
            classify_macos_chassis(
                Some("MacBook Pro"),
                Some("MacBook Pro (14-inch, Nov 2023)"),
                Some("Mac15,6"),
                true,
            )
            .as_deref(),
            Some("Laptop")
        );
        assert_eq!(
            classify_macos_chassis(Some("Mac Studio"), None, Some("Mac14,13"), false).as_deref(),
            Some("Mini PC")
        );
        assert_eq!(
            classify_macos_chassis(None, None, Some("iMac21,1"), false).as_deref(),
            Some("All-in-One")
        );
        assert_eq!(
            classify_macos_chassis(None, None, Some("Mac15,6"), false),
            None
        );
    }

    #[test]
    fn test_format_memory_and_logical_disk_percentages() {
        let gb = 1024u64 * 1024 * 1024;
        assert_eq!(format_memory_usage(9 * gb, 18 * gb), "9.0 / 18.0 GB (50%)");
        assert_eq!(format_memory_usage(0, 0), "0.0 / 0.0 GB (0%)");
        assert_eq!(
            format_logical_disk("/", 1000 * gb, 490 * gb, "apfs"),
            "/ (apfs): 490.0 GB free / 1000.0 GB (51%)"
        );
    }

    #[test]
    fn test_parse_launchd_and_editor_versions() {
        let embedded =
            b"\0\0<dict><key>CFBundleShortVersionString</key><string>7.0.0</string></dict>\0";
        assert_eq!(
            parse_embedded_launchd_version(embedded).as_deref(),
            Some("7.0.0")
        );
        assert_eq!(parse_embedded_launchd_version(b"no plist here"), None);

        assert_eq!(
            parse_editor_version_output("hx", "helix 25.07.1 (a05c151b)\n").as_deref(),
            Some("hx 25.07.1")
        );
        assert_eq!(
            parse_editor_version_output("nvim", "NVIM v0.11.0\nBuild type: Release\n").as_deref(),
            Some("nvim 0.11.0")
        );
        assert_eq!(parse_editor_version_output("hx", "unknown"), None);
    }

    #[test]
    fn test_linux_os_init_chassis_and_efi_bootmgr_helpers() {
        let os_release = "\
NAME=\"Fedora Linux\"
VERSION=\"44 (Workstation Edition)\"
PRETTY_NAME=\"Fedora Linux 44 (Workstation Edition)\"
ID=fedora
";
        assert_eq!(
            parse_os_release_pretty_name(os_release).as_deref(),
            Some("Linux (Fedora Linux 44 (Workstation Edition))")
        );
        assert_eq!(parse_os_release_pretty_name("ID=fedora\n"), None);

        assert_eq!(
            parse_systemd_shared_lib_version(&[
                "libsystemd-core-259.10-1.fc44.so",
                "libsystemd-shared-259.10-1.fc44.so"
            ])
            .as_deref(),
            Some("259.10-1.fc44")
        );
        assert_eq!(parse_systemd_shared_lib_version(&["libc.so.6"]), None);

        assert!(is_known_init_daemon("systemd"));
        assert!(is_known_init_daemon("openrc-init"));
        assert!(!is_known_init_daemon("exe"));
        assert!(!is_known_init_daemon("bwrap"));

        assert_eq!(dmi_chassis_label(10), Some("Laptop"));
        assert_eq!(dmi_chassis_label(31), Some("Convertible"));
        assert_eq!(dmi_chassis_label(32), Some("Detachable"));
        assert_eq!(dmi_chassis_label(999), None);

        // LoaderInfo efivar: 4-byte attributes + UTF-16LE "GRUB 2.12\0"
        let mut loader_var = vec![0x06, 0x00, 0x00, 0x00];
        for u in "GRUB 2.12\0".encode_utf16() {
            loader_var.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(
            parse_efi_utf16le_var(&loader_var).as_deref(),
            Some("GRUB 2.12")
        );

        // Boot0000 efivar: 4-byte efivar attrs + 4-byte load_option attrs + 2-byte fp_len
        // + UTF-16LE "Fedora\0" + Media File Path node (type 4, subtype 4) "\EFI\fedora\shimx64.efi\0"
        let path_str = "\\EFI\\fedora\\shimx64.efi\0";
        let path_bytes: Vec<u8> = path_str
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let node_len = (4 + path_bytes.len()) as u16;
        let mut boot_var = vec![0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        boot_var.extend_from_slice(&node_len.to_le_bytes());
        for u in "Fedora\0".encode_utf16() {
            boot_var.extend_from_slice(&u.to_le_bytes());
        }
        boot_var.push(4);
        boot_var.push(4);
        boot_var.extend_from_slice(&node_len.to_le_bytes());
        boot_var.extend_from_slice(&path_bytes);

        let (desc, fp) = parse_efi_boot_option(&boot_var).expect("valid EFI_LOAD_OPTION");
        assert_eq!(desc, "Fedora");
        assert_eq!(fp.as_deref(), Some("\\EFI\\fedora\\shimx64.efi"));
        assert_eq!(
            format_efi_bootmgr(Some("GRUB 2.12"), Some((desc.as_str(), fp.as_deref()))).as_deref(),
            Some("GRUB 2.12 (Fedora - \\EFI\\fedora\\shimx64.efi)")
        );
    }

    #[test]
    fn test_civil_to_epoch_secs_and_iso8601_offsets() {
        // Unix epoch in UTC (+00:00)
        assert_eq!(civil_to_epoch_secs(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(
            format_local_iso8601(0, 1970, 1, 1, 0, 0, 0).as_deref(),
            Some("1970-01-01T00:00:00+00:00")
        );

        // Negative offset crossing midnight backward (America/Los_Angeles -08:00)
        assert_eq!(
            format_local_iso8601(0, 1969, 12, 31, 16, 0, 0).as_deref(),
            Some("1969-12-31T16:00:00-08:00")
        );

        // Positive whole-hour, half-hour, quarter-hour, and extreme offsets
        assert_eq!(
            format_local_iso8601(1_700_000_000, 2023, 11, 15, 3, 43, 20).as_deref(),
            Some("2023-11-15T03:43:20+05:30")
        );
        assert_eq!(
            format_local_iso8601(1_700_000_000, 2023, 11, 15, 3, 58, 20).as_deref(),
            Some("2023-11-15T03:58:20+05:45")
        );
        assert_eq!(
            format_local_iso8601(1_700_000_000, 2023, 11, 15, 12, 13, 20).as_deref(),
            Some("2023-11-15T12:13:20+14:00")
        );

        // Leap day (2024-02-29T00:00:00Z = 1_709_164_800)
        assert_eq!(
            civil_to_epoch_secs(2024, 2, 29, 0, 0, 0),
            Some(1_709_164_800)
        );
        assert_eq!(
            format_local_iso8601(1_709_164_800, 2024, 2, 29, 0, 0, 0).as_deref(),
            Some("2024-02-29T00:00:00+00:00")
        );

        // Leap second clamped to :59 cleanly without failing
        assert_eq!(
            format_local_iso8601(1_700_000_039, 2023, 11, 14, 22, 13, 60).as_deref(),
            Some("2023-11-14T22:13:59+00:00")
        );

        // Invalid fields / offsets >= 24 hours rejected
        assert_eq!(civil_to_epoch_secs(2024, 0, 1, 0, 0, 0), None);
        assert_eq!(civil_to_epoch_secs(2024, 13, 1, 0, 0, 0), None);
        assert_eq!(civil_to_epoch_secs(2024, 1, 32, 0, 0, 0), None);
        assert_eq!(civil_to_epoch_secs(2024, 1, 1, 24, 0, 0), None);
        assert_eq!(civil_to_epoch_secs(2024, 1, 1, 0, 60, 0), None);
        assert_eq!(civil_to_epoch_secs(2024, 1, 1, 0, 0, 61), None);
        assert_eq!(format_local_iso8601(0, 1970, 1, 2, 0, 0, 0), None);
        assert_eq!(format_local_iso8601(0, 1969, 12, 31, 0, 0, 0), None);
        assert_eq!(format_local_iso8601(0, -1, 1, 1, 0, 0, 0), None);
    }

    #[test]
    fn test_format_boot_time_produces_iso8601() {
        let formatted = format_boot_time(1_700_000_000);
        assert_eq!(formatted.len(), 25, "unexpected format: {formatted}");
        assert_eq!(&formatted[10..11], "T", "missing T: {formatted}");
        assert!(
            matches!(&formatted[19..20], "+" | "-"),
            "missing offset sign: {formatted}"
        );
        assert_eq!(&formatted[22..23], ":", "missing offset colon: {formatted}");
    }

    #[test]
    fn test_parse_cpu_list_range() {
        assert_eq!(parse_cpu_list_range("0-1"), vec![0, 1]);
        assert_eq!(parse_cpu_list_range("0,12\n"), vec![0, 12]);
        assert_eq!(parse_cpu_list_range("0-2,8-9"), vec![0, 1, 2, 8, 9]);
        assert_eq!(parse_cpu_list_range("7"), vec![7]);
        assert!(parse_cpu_list_range("3-1").is_empty());
        assert!(parse_cpu_list_range("ff00").is_empty());
    }

    #[test]
    fn test_parse_linux_cpuinfo() {
        let x86_smt = "\
processor\t: 0
vendor_id\t: AuthenticAMD
model name\t: AMD Ryzen 9 7950X 16-Core Processor  
physical id\t: 0
core id\t\t: 0

processor\t: 1
vendor_id\t: AuthenticAMD
model name\t: AMD Ryzen 9 7950X 16-Core Processor  
physical id\t: 0
core id\t\t: 1

processor\t: 2
vendor_id\t: AuthenticAMD
model name\t: AMD Ryzen 9 7950X 16-Core Processor  
physical id\t: 0
core id\t\t: 0
";
        assert_eq!(
            parse_linux_cpuinfo(x86_smt),
            Some((
                Some("AMD Ryzen 9 7950X 16-Core Processor".to_string()),
                3,
                Some(2)
            ))
        );

        let arm64 = "\
processor\t: 0
BogoMIPS\t: 48.00
CPU implementer\t: 0x41
CPU part\t: 0xd0c

processor\t: 1
BogoMIPS\t: 48.00
CPU implementer\t: 0x41
CPU part\t: 0xd0c
";
        assert_eq!(parse_linux_cpuinfo(arm64), Some((None, 2, Some(2))));
        assert_eq!(parse_linux_cpuinfo(""), None);
    }

    #[test]
    fn test_format_local_datetime_layout() {
        let formatted = format_local_datetime(1_700_000_000).unwrap();
        // Expect `YYYY-MM-DD HH:MM:SS ±HH:MM` (26 chars).
        assert_eq!(formatted.len(), 26, "unexpected format: {formatted}");
        assert_eq!(&formatted[10..11], " ", "missing space: {formatted}");
        assert_eq!(&formatted[19..20], " ", "missing offset space: {formatted}");
        assert!(
            matches!(&formatted[20..21], "+" | "-"),
            "missing offset sign: {formatted}"
        );
        assert_eq!(&formatted[23..24], ":", "missing offset colon: {formatted}");
    }

    #[test]
    fn test_format_top_processes_ranking_and_memory() {
        let entries = vec![
            ("idle-worker".to_string(), 50, 5.0_f32, 800 * 1024 * 1024),
            ("chrome".to_string(), 200, 12.5_f32, 1_500_000_000),
            ("firefox".to_string(), 100, 12.5_f32, 2_000_000_000),
            ("rust-analyzer".to_string(), 300, 42.25_f32, 512 * 1024),
            ("cat".to_string(), 10, 0.0_f32, 512),
        ];
        assert_eq!(
            format_top_processes(&entries, 3),
            vec![
                "rust-analyzer (300) - 42.2% CPU, 512.0 KiB".to_string(),
                "firefox (100) - 12.5% CPU, 1.9 GiB".to_string(),
                "chrome (200) - 12.5% CPU, 1.4 GiB".to_string(),
            ]
        );
    }

    #[test]
    fn test_needs_active_interface_covers_net_and_net_io() {
        assert!(needs_active_interface(true, false));
        assert!(needs_active_interface(false, true));
        assert!(needs_active_interface(true, true));
        assert!(!needs_active_interface(false, false));
    }

    #[test]
    fn test_collect_net_io_only_resolves_active_interface_without_enumerating_networks() {
        let info = SystemInfo::collect(CollectOptions {
            fields: Some(vec!["net-io".into()]),
            ..Default::default()
        })
        .unwrap();
        assert!(info.networks.is_empty());
        assert!(info.local_ip.is_none());

        if let Some(expected) = crate::network::detect_active_interface_and_local_ip().1 {
            if crate::io::sample_net_io()
                .iter()
                .any(|c| c.device == expected)
            {
                assert_eq!(info.active_interface.as_deref(), Some(expected.as_str()));
                assert_eq!(info.net_io.len(), 1);
                assert!(
                    info.net_io[0].starts_with(&format!("{expected} RX:")),
                    "unexpected net-io line: {:?}",
                    info.net_io
                );
            }
        }
    }

    #[test]
    fn test_collect_process_backed_fields_without_sysinfo_table() {
        let info = collect_fields(&["procs", "top", "shell", "terminal", "wm"]);
        assert!(info.processes > 0, "expected processes > 0");
        assert!(!info.top.is_empty(), "expected non-empty top list");
        if cfg!(target_os = "macos") {
            assert!(info.wm.is_some(), "expected macOS wm");
        }
    }

    #[test]
    fn collect_with_state_reuses_baselines_for_fast_second_tick() {
        let opts = || CollectOptions {
            fields: Some(vec![
                "cpu-usage".into(),
                "disk-io".into(),
                "net-io".into(),
                "top".into(),
            ]),
            ..Default::default()
        };
        let mut state = CollectState::new();
        let _first = SystemInfo::collect_with_state(opts(), &mut state).unwrap();
        assert!(state.has_cpu_baseline());
        assert!(state.has_disk_io_baseline());
        assert!(state.has_net_io_baseline());
        assert!(state.has_top_baseline());

        std::thread::sleep(
            sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + std::time::Duration::from_millis(25),
        );
        let t0 = std::time::Instant::now();
        let second = SystemInfo::collect_with_state(opts(), &mut state).unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < sysinfo::MINIMUM_CPU_UPDATE_INTERVAL,
            "second tick with reused CollectState slept for baseline ({elapsed:?})"
        );
        assert!(
            !second.top.is_empty(),
            "expected non-empty top list on reused state"
        );
    }

    #[test]
    fn collect_with_state_clears_unrequested_baselines() {
        let mut state = CollectState::new();
        let _ = SystemInfo::collect_with_state(
            CollectOptions {
                fields: Some(vec![
                    "cpu-usage".into(),
                    "disk-io".into(),
                    "net-io".into(),
                    "top".into(),
                ]),
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
        assert!(state.has_cpu_baseline());
        assert!(state.has_disk_io_baseline());
        assert!(state.has_net_io_baseline());
        assert!(state.has_top_baseline());

        let _ = SystemInfo::collect_with_state(
            CollectOptions {
                fields: Some(vec!["os".into()]),
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
        assert!(!state.has_cpu_baseline());
        assert!(!state.has_disk_io_baseline());
        assert!(!state.has_net_io_baseline());
        assert!(!state.has_top_baseline());

        // `clear()` resets all baselines explicitly.
        let _ = SystemInfo::collect_with_state(
            CollectOptions {
                fields: Some(vec!["cpu-usage".into(), "top".into()]),
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
        assert!(state.has_cpu_baseline());
        assert!(state.has_top_baseline());
        state.clear();
        assert!(!state.has_cpu_baseline());
        assert!(!state.has_disk_io_baseline());
        assert!(!state.has_net_io_baseline());
        assert!(!state.has_top_baseline());
    }
}
