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
    #[serde(alias = "c", alias = "C", alias = "Celsius", alias = "CELSIUS")]
    Celsius,
    /// Degrees Fahrenheit.
    #[serde(alias = "f", alias = "F", alias = "Fahrenheit", alias = "FAHRENHEIT")]
    Fahrenheit,
}

impl TempUnit {
    /// Canonical lowercase name (`"celsius"` or `"fahrenheit"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Celsius => "celsius",
            Self::Fahrenheit => "fahrenheit",
        }
    }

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
#[non_exhaustive]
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

impl CollectOptions {
    /// Creates default collection options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables or disables long-mode disk/probe collection.
    pub fn with_long(mut self, long: bool) -> Self {
        self.long = long;
        self
    }

    /// Enables or disables full-mode collection (including FUSE mounts).
    pub fn with_full(mut self, full: bool) -> Self {
        self.full = full;
        self
    }

    /// Restricts collection to the specified field keys (`None` collects all fields).
    pub fn with_fields(mut self, fields: Option<Vec<String>>) -> Self {
        self.fields = fields;
        self
    }

    /// Sets an explicit weather location override (city, ZIP, airport code, or coordinates).
    pub fn with_weather_location(mut self, location: Option<String>) -> Self {
        self.weather_location = location;
        self
    }

    /// Sets the temperature unit used for weather formatting.
    pub fn with_weather_unit(mut self, unit: crate::weather::WeatherUnit) -> Self {
        self.weather_unit = unit;
        self
    }

    /// Enables or disables per-probe timing output on stderr.
    pub fn with_timing(mut self, timing: bool) -> Self {
        self.timing = timing;
        self
    }

    /// Skips or enables outbound network probes (`public-ip`, `weather`).
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    /// Skips or enables identifying network/domain/DNS probes for redaction.
    pub fn with_private(mut self, private: bool) -> Self {
        self.private = private;
        self
    }

    /// Sets the temperature unit used for hardware sensor readings.
    pub fn with_temp_unit(mut self, unit: TempUnit) -> Self {
        self.temp_unit = unit;
        self
    }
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
    npu_usage: Option<crate::npu_usage::NpuUsageSample>,
    #[cfg(target_os = "macos")]
    mac_top: Option<crate::macos_ffi::MacTopSample>,
    #[cfg(target_os = "linux")]
    linux_top: Option<crate::proc_tree::LinuxTopSample>,
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
        #[cfg(target_os = "linux")]
        let has_top = self.linux_top.is_some();
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let has_top = self.top_sys.is_some();
        f.debug_struct("CollectState")
            .field("has_cpu", &has_cpu)
            .field("has_disk_io", &self.disk_io.is_some())
            .field("has_net_io", &self.net_io.is_some())
            .field("has_npu_usage", &self.npu_usage.is_some())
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
        self.npu_usage = None;
        #[cfg(target_os = "macos")]
        {
            self.mac_top = None;
        }
        #[cfg(target_os = "linux")]
        {
            self.linux_top = None;
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
    pub(crate) fn has_npu_usage_baseline(&self) -> bool {
        self.npu_usage.is_some()
    }

    #[cfg(test)]
    pub(crate) fn has_top_baseline(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.mac_top.is_some()
        }
        #[cfg(target_os = "linux")]
        {
            self.linux_top.is_some()
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            self.top_sys.is_some()
        }
    }
}

/// Comprehensive system information data structure.
///
/// This struct holds all the metrics collected from the system,
/// ranging from OS details to hardware specs and network status.
#[derive(Debug, Clone, Default, serde::Serialize)]
#[non_exhaustive]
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
    /// Battery status, charge level, time remaining, and health.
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
    /// Vulkan API version and driver, e.g. `1.4.354 - radv [Mesa 26.1.8]`.
    pub vulkan: Option<String>,
    /// OpenGL version string from a headless/hidden context.
    pub opengl: Option<String>,
    /// OpenCL platform version, provider, and the device it exposes (if any).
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
    /// Connected keyboards; ambiguous merged-capability receiver devices (such as Logitech
    /// Unifying/Bolt) may be deliberately omitted from both this field and [`Self::mouse`].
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
    /// Live NPU utilization (and memory usage where exposed) per active NPU.
    pub npu_usage: Vec<String>,
}

pub(crate) mod cpu;
mod system;
fn finish_npu_usage_sample(
    before: crate::npu_usage::NpuUsageSample,
    after: Option<crate::npu_usage::NpuUsageSample>,
    state: Option<&mut CollectState>,
) -> Vec<String> {
    if let Some(after) = after {
        let entries = crate::npu_usage::compute_npu_usage(&before, &after);
        let lines = crate::npu_usage::format_npu_usage_entries(&entries);
        if let Some(st) = state {
            st.npu_usage = Some(after);
        }
        lines
    } else {
        if let Some(st) = state {
            st.npu_usage = Some(before);
        }
        Vec::new()
    }
}

#[cfg(test)]
mod tests;
mod time;

use cpu::*;
use system::*;
use time::*;

/// Runs a probe either inline on the current thread or on a freshly spawned OS thread.
enum MaybeAsync<T> {
    Ready(T),
    Spawned(std::thread::JoinHandle<T>),
}

impl<T: Send + 'static> MaybeAsync<T> {
    fn spawn_or_run(run_inline: bool, f: impl FnOnce() -> T + Send + 'static) -> Self {
        if run_inline {
            Self::Ready(f())
        } else {
            Self::Spawned(std::thread::spawn(f))
        }
    }

    fn join(self) -> std::thread::Result<T> {
        match self {
            Self::Ready(val) => Ok(val),
            Self::Spawned(handle) => handle.join(),
        }
    }
}

/// Returns `true` for fields whose Linux collection stays fast and in-process without thread
/// spawning overhead.
pub(super) fn is_fast_linux_inline_field(field: &str) -> bool {
    let norm = field.to_lowercase().replace(['-', '_'], " ");
    let compact = norm.replace(' ', "");
    matches!(
        compact.as_str(),
        "os" | "kernel"
            | "host"
            | "arch"
            | "cpu"
            | "gpu"
            | "memory"
            | "swap"
            | "disk"
            | "net"
            | "uptime"
            | "boottime"
            | "load"
            | "locale"
            | "user"
            | "datetime"
    )
}

/// Decides whether early workers (`cpu`, `gpu`, `net`) should execute inline instead of
/// spawning OS threads.
///
/// - Full/long/unfiltered requests always run concurrently.
/// - On Linux, `--short` and subsets of [`is_fast_linux_inline_field`] avoid `clone3`, thread
///   stack mapping, and futex overhead.
/// - Off Linux, only runs inline when at most one early worker would be spawned (so macOS and
///   Windows `--short` keep `gpu` and `net` overlapped).
pub(super) fn should_run_inline(
    is_linux: bool,
    opts: &CollectOptions,
    active_early_workers: usize,
    has_heavy_or_scoped_probe: bool,
) -> bool {
    let Some(fields) = opts.fields.as_deref() else {
        return false;
    };
    if opts.long || opts.full || has_heavy_or_scoped_probe {
        return false;
    }
    if is_linux {
        fields.iter().all(|f| is_fast_linux_inline_field(f))
    } else {
        active_early_workers <= 1
    }
}

#[doc(hidden)]
pub use cpu::{detect_cpu_cache, detect_cpu_freq_range, format_cpu_cores};
#[cfg(all(
    feature = "live",
    any(not(any(target_os = "linux", target_os = "windows")), test)
))]
pub(crate) use system::is_ignored_sensor_label;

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
        let want_npu_usage = should_collect("npu-usage")
            || should_collect("npu usage")
            || should_collect("npu_usage");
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
        let prev_npu_usage = if want_npu_usage {
            state.as_deref_mut().and_then(|s| s.npu_usage.take())
        } else {
            if let Some(st) = state.as_deref_mut() {
                st.npu_usage = None;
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
        let npu_usage_0 = if want_npu_usage {
            prev_npu_usage.map(|s| (s, None)).or_else(|| {
                let sampled_at = std::time::Instant::now();
                crate::timing::timed("npu-usage-init", crate::npu_usage::sample_npu_usage)
                    .map(|sample| (sample, Some(sampled_at)))
            })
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
        // Vulkan/OpenGL/OpenCL are collected together: all three dlopen a loader and
        // talk to the same driver stack, so splitting them across threads would buy
        // contention rather than overlap. Start immediately after network handles so the
        // ~75-80 ms driver query does not wait behind thread-spawn setup for 25 sibling probes.
        let gpu_apis_handle =
            if should_collect("vulkan") || should_collect("opengl") || should_collect("opencl") {
                Some(std::thread::spawn(move || {
                    crate::timing::timed("gpu-apis", crate::gpu_api::detect_gpu_apis)
                }))
            } else {
                None
            };

        // Probes that borrow nothing start here, before the serial setup below, so the
        // ~0.1-0.35 ms a new thread waits for an idle core to wake (measured on an x86_64
        // laptop; C3 exit latency is 350 us) overlaps `sys-init`, `os`, `disk` and the rest instead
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
        let want_gpu = should_collect("gpu");
        let long_mode = opts.long;
        let need_active_iface = needs_active_interface(want_net, want_net_io);
        let active_early_workers = usize::from(want_cpu && !sys_needs_cpus)
            + usize::from(want_gpu)
            + usize::from(need_active_iface);
        let has_heavy_or_scoped_probe = weather_handle.is_some()
            || public_ip_handle.is_some()
            || gpu_apis_handle.is_some()
            || sys_needs_cpus
            || want_cpu_usage
            || want_cpu_cache
            || want_disk_io
            || want_net_io
            || want_npu_usage
            || want_domain
            || want_domain_search
            || want_battery
            || want_init
            || want_chassis
            || want_bootmgr
            || want_login_manager
            || want_brightness
            || want_power_adapter
            || want_power_profile
            || want_gpu_usage
            || want_tpm
            || want_virtualization
            || want_security
            || want_top
            || want_codec
            || want_editor
            || want_terminal
            || want_terminal_font
            || want_terminal_theme
            || want_terminal_size
            || want_users
            || want_wm
            || want_desktop
            || want_wm_theme
            || want_wallpaper
            || should_collect("shell")
            || should_collect("npu")
            || should_collect("packages")
            || should_collect("motherboard")
            || should_collect("bios")
            || should_collect("display")
            || should_collect("audio")
            || should_collect("wifi")
            || should_collect("bluetooth")
            || should_collect("theme")
            || should_collect("icons")
            || should_collect("cursor")
            || should_collect("font")
            || should_collect("camera")
            || should_collect("gamepad")
            || should_collect("phys disk")
            || should_collect("phys mem")
            || should_collect("temp")
            || should_collect("keyboard")
            || should_collect("mouse")
            || should_collect("dns")
            || should_collect("btrfs")
            || should_collect("zpool")
            || should_collect("media")
            || should_collect("player");
        let run_inline = should_run_inline(
            cfg!(target_os = "linux"),
            &opts,
            active_early_workers,
            has_heavy_or_scoped_probe,
        );
        // The `cpu` name/topology probe when `sys` will not load the CPU list anyway:
        // - Linux parses `/proc/cpuinfo` in a single pre-sized read (also extracting `physical`
        //   and SMT `core_groups`), falling back to `sysinfo` only for ARM implementer/part
        //   names or malformed files.
        // - Windows queries `RelationProcessorCore` once for both `physical` and hybrid tiers.
        let cpu_early_handle = (want_cpu && !sys_needs_cpus).then(|| {
            MaybeAsync::spawn_or_run(
                run_inline,
                move || -> (String, usize, Option<usize>, Option<String>) {
                    crate::timing::timed("cpu", || {
                        #[cfg(target_os = "linux")]
                        {
                            if let Some(ci) = read_linux_cpuinfo()
                                .as_deref()
                                .and_then(parse_linux_cpuinfo_detailed)
                            {
                                let (brand, logical) = match ci.brand {
                                    Some(brand) => (brand, ci.logical),
                                    None => System::new_with_specifics(
                                        sysinfo::RefreshKind::nothing()
                                            .with_cpu(own_cpu_refresh_kind()),
                                    )
                                    .map(|own| (cpu_brand(own.cpus()), own.cpus().len()))
                                    .unwrap_or_else(|_| (cpu_brand(&[]), ci.logical)),
                                };
                                return (
                                    brand,
                                    logical,
                                    ci.physical,
                                    detect_hybrid_cores_with_groups(
                                        logical,
                                        ci.core_groups.as_deref(),
                                    ),
                                );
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
                },
            )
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
        let gpu_handle = if want_gpu {
            Some(MaybeAsync::spawn_or_run(run_inline, move || {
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
        // (or inline for lightweight Linux requests).
        let network_ips_handle = if need_active_iface {
            Some(MaybeAsync::spawn_or_run(run_inline, move || {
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
        // table just for it: ~13–17 ms of delay on macOS arm64 before CoreAudio even started.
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
                    #[cfg(target_os = "windows")]
                    {
                        let lines = crate::win_sensors::windows_temp_lines(temp_unit);
                        if !lines.is_empty() {
                            return lines;
                        }
                    }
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
        #[cfg(target_os = "linux")]
        let prev_linux_top = if want_top {
            state.as_deref_mut().and_then(|s| s.linux_top.take())
        } else {
            if let Some(st) = state.as_deref_mut() {
                st.linux_top = None;
            }
            None
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
            #[cfg(target_os = "linux")]
            {
                want_top && prev_linux_top.is_none()
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
                    #[cfg(target_os = "linux")]
                    {
                        crate::proc_tree::sample_linux_top_baseline(std::process::id())
                    }
                    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
        let want_memory = should_collect("memory");
        let want_swap = should_collect("swap");
        #[cfg(target_os = "linux")]
        let linux_mem = if want_memory || want_swap {
            crate::timing::timed("memory", read_linux_meminfo_summary)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let sys_needs_memory = (want_memory || want_swap) && linux_mem.is_none();
        #[cfg(not(target_os = "linux"))]
        let sys_needs_memory = want_memory || want_swap;
        if sys_needs_memory {
            refresh_kind = refresh_kind.with_memory(sysinfo::MemoryRefreshKind::everything());
        }
        let sys_needs_procs = needs_process_list(should_collect);
        if sys_needs_procs {
            refresh_kind = refresh_kind.with_processes(sysinfo::ProcessRefreshKind::nothing());
        }

        // `mut` is only needed off-Windows (refresh_cpu_usage below); on Windows CPU usage
        // comes from GetSystemTimes, so `sys` is never mutated there.
        let need_sys = sys_has_cpus || sys_needs_memory || sys_needs_procs;
        let sys: Option<System> = if need_sys {
            Some(crate::timing::timed("sys-init", || {
                System::new_with_specifics(refresh_kind)
            })?)
        } else {
            None
        };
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

        #[cfg(target_os = "linux")]
        let (kernel, hostname) = match crate::timing::timed("uname", read_linux_uname) {
            Some((rel, node)) => (Some(rel), Some(node)),
            None => (
                crate::timing::timed("kernel", || System::kernel_version().ok()),
                crate::timing::timed("host", || System::host_name().ok()),
            ),
        };
        #[cfg(not(target_os = "linux"))]
        let kernel = crate::timing::timed("kernel", || System::kernel_version().ok());
        #[cfg(not(target_os = "linux"))]
        let hostname = crate::timing::timed("host", || System::host_name().ok());

        // `cpu`'s name and logical count: from `sys` when it already loaded the CPU list
        // for `cpu-freq`/`cpu-usage` (free here), otherwise read by the concurrent `cpu`
        // probe below, off the serial path.
        let cpu_from_sys: Option<(String, usize)> = (want_cpu && sys_has_cpus)
            .then(|| sys.as_ref().map(|s| (cpu_brand(s.cpus()), s.cpus().len())))
            .flatten();
        let memory = if want_memory {
            #[cfg(target_os = "linux")]
            if let Some(m) = linux_mem {
                format_memory_usage(m.mem_used, m.mem_total)
            } else if let Some(ref s) = sys {
                format_memory_usage(s.used_memory(), s.total_memory())
            } else {
                String::new()
            }
            #[cfg(not(target_os = "linux"))]
            if let Some(ref s) = sys {
                format_memory_usage(s.used_memory(), s.total_memory())
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let swap = if want_swap {
            #[cfg(target_os = "linux")]
            if let Some(m) = linux_mem {
                if m.swap_total > 0 {
                    format_memory_usage(m.swap_used, m.swap_total)
                } else {
                    "No swap".to_string()
                }
            } else if let Some(ref s) = sys {
                if s.total_swap() > 0 {
                    format_memory_usage(s.used_swap(), s.total_swap())
                } else {
                    "No swap".to_string()
                }
            } else {
                String::new()
            }
            #[cfg(not(target_os = "linux"))]
            if let Some(ref s) = sys {
                if s.total_swap() > 0 {
                    format_memory_usage(s.used_swap(), s.total_swap())
                } else {
                    "No swap".to_string()
                }
            } else {
                String::new()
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
            let home = if !opts.long {
                Some(dirs::home_dir().unwrap_or_else(|| std::path::PathBuf::from("/")))
            } else {
                None
            };
            let disks_list = crate::timing::timed("disk", || {
                crate::disk::detect_logical_disks_for_path(opts.full, home.as_deref())
            });
            let format_disk = |(mount, total, avail, fs): &(String, u64, u64, String)| {
                format_logical_disk(mount, *total, *avail, fs)
            };
            if let Some(home_path) = home.as_deref() {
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
                sys.as_ref().map_or(0, |s| s.processes().len())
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
        let has_scoped_probe = (want_cpu && sys_has_cpus)
            || should_collect("shell")
            || want_terminal
            || want_terminal_font
            || want_terminal_theme
            || want_wm_theme
            || want_wallpaper;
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
        ) = if has_scoped_probe {
            crate::timing::timed("scope", || {
                let mut wm_h = wm_handle;
                let mut dp_h = desktop_proc_handle;
                let mut de_env = desktop_from_env;
                let sys_ref = sys.as_ref();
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
                    // which on Windows means starting PowerShell — measured at ~570 ms on Windows 11.
                    // Until v0.17.6 that ran serially after this scope and was the largest single
                    // cost in `--long` and `--full`; here it overlaps the other probes instead. It
                    // only reads `sys`.
                    let shell_handle = if should_collect("shell") {
                        Some(s.spawn(|| {
                            crate::timing::timed("shell", || crate::shell::detect_shell(sys_ref))
                        }))
                    } else {
                        None
                    };
                    let terminal_handle =
                        if want_terminal || want_terminal_font || want_terminal_theme {
                            Some(s.spawn(|| {
                                let detected = crate::timing::timed("terminal", || {
                                    crate::terminal::detect_terminal(sys_ref)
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
                                    None, None, None, None, None, None, None, None, None, None,
                                    None, 0,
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
            })
        } else {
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
                None,
                cpu_early_handle
                    .map(|h| h.join().unwrap_or_default())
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
                (None, None, None),
                (
                    wm_handle.and_then(|h| h.join().ok().flatten()),
                    desktop_from_env
                        .or_else(|| desktop_proc_handle.and_then(|h| h.join().ok().flatten())),
                    None,
                    None,
                ),
                security_handle.and_then(|h| h.join().ok().flatten()),
                codec_handle.and_then(|h| h.join().ok().flatten()),
                gpu_usage_handle
                    .map(|h| h.join().unwrap_or_default())
                    .unwrap_or_default(),
                npu_handle
                    .map(|h| h.join().unwrap_or_default())
                    .unwrap_or_default(),
            )
        };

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
            sys.as_ref().and_then(|s| s.cpus().first()).map(|c| {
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
                } else if let Some(mut cpu_sys) = sys {
                    let (formatted, t1, own1) =
                        finish_unix_cpu_usage(&mut cpu_sys, cpu_usage_t0, cpu_usage_own0);
                    if let Some(st) = state.as_deref_mut() {
                        st.cpu_sys = Some((cpu_sys, t1, own1));
                    }
                    formatted
                } else {
                    None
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
        let (disk_io, net_io, npu_usage) =
            if disk_io_0.is_some() || net_io_0.is_some() || npu_usage_0.is_some() {
                let floor = std::time::Duration::from_millis(100);
                let min_elapsed = [
                    disk_io_0.as_ref().map(|(_, t)| t.elapsed()),
                    net_io_0.as_ref().map(|(_, t)| t.elapsed()),
                    npu_usage_0
                        .as_ref()
                        .and_then(|(_, t_opt)| t_opt.map(|t| t.elapsed())),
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
                let npu_usage = if let Some((before, _)) = npu_usage_0 {
                    finish_npu_usage_sample(
                        before,
                        crate::npu_usage::sample_npu_usage(),
                        state.as_deref_mut(),
                    )
                } else {
                    Vec::new()
                };
                (disk_io, net_io, npu_usage)
            } else {
                (Vec::new(), Vec::new(), Vec::new())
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
            #[cfg(target_os = "linux")]
            {
                let (lines, next_sample) = crate::timing::timed("top", || {
                    let Some(sample) =
                        prev_linux_top.or_else(|| top_init_handle.and_then(|h| h.join().ok()))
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
                    let (entries, next_sample) =
                        crate::proc_tree::finish_linux_top_sample_with_next(
                            &sample,
                            std::process::id(),
                            3,
                        );
                    (format_top_processes(&entries, 3), Some(next_sample))
                });
                if let (Some(st), Some(next_sample)) = (state, next_sample) {
                    st.linux_top = Some(next_sample);
                }
                lines
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
            npu_usage,
        })
    }
}
