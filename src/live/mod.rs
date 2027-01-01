// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Numeric, stateful live-telemetry engine for interactive monitors (Linux, macOS, Windows).
//!
//! Unlike [`crate::SystemInfo::collect`], which formats one-shot strings for CLI display,
//! this module exposes raw numeric snapshots (`#[non_exhaustive]`, [`serde::Serialize`]) and
//! a persistent [`LiveCollector`] that carries counter baselines across ticks with zero sleeps.
//!
//! Enable only this surface (without bundled C SQLite used by Linux package counting) via:
//!
//! ```toml
//! [dependencies]
//! retch-sysinfo = { version = "0.4", default-features = false, features = ["live"] }
//! ```

mod cpu;
mod gpu;
mod io;
mod memory;
mod npu;
mod pressure;
pub(crate) mod process;
mod sensors;

use std::ops::{BitAnd, BitOr};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

pub use cpu::{CoreKind, CoreSnapshot, CpuSnapshot, CpuTopology, CpuUsage};
#[cfg(target_os = "windows")]
pub(crate) use gpu::{classify_gpu_process_kind, sort_gpu_processes};
#[cfg(target_os = "macos")]
pub(crate) use gpu::{
    is_macos_accel_client_class, parse_macos_user_client_creator, MacGpuClientSample,
};
pub use gpu::{
    GpuEngineKind, GpuEngineSnapshot, GpuLiveSnapshot, GpuProcessKind, GpuProcessSnapshot,
};
pub use io::{DiskIoSnapshot, FilesystemSnapshot, NetIoSnapshot, WifiLinkSnapshot};
pub use memory::{MemorySnapshot, ZramSnapshot};
pub use npu::NpuLiveSnapshot;
pub use pressure::{PressureSnapshot, PsiAverages, PsiResource};
pub use process::{
    inspect_process, inspect_process_env, send_process_signal, ProcessDetail, ProcessEnvVar,
    ProcessSignal, ProcessSnapshot, ProcessSocket, ProcessState, ProcessUnixSocket, SignalError,
    SocketProtocol, SocketState,
};
pub use sensors::{
    BatteryLiveSnapshot, FanReading, PowerReading, SensorCategory, SensorsSnapshot, TempReading,
};

/// Bitmask selecting which telemetry subsystems [`LiveCollector::sample_masked`] refreshes.
///
/// Each subsystem maintains its own timestamp baseline, so polling slow groups (such as
/// filesystems or battery) less frequently than CPU/network/disk keeps rate calculations exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LiveMask(u16);

impl LiveMask {
    /// Empty mask (refreshes only timestamp, uptime, and load average).
    pub const EMPTY: Self = Self(0);
    /// Aggregate and per-core CPU utilization, frequency, and scheduler counters.
    pub const CPU: Self = Self(1 << 0);
    /// RAM breakdown, swap, and Linux ZRAM compression metrics.
    pub const MEMORY: Self = Self(1 << 1);
    /// Live GPU utilization, VRAM, thermals, clocks, and power draw.
    pub const GPU: Self = Self(1 << 2);
    /// Physical whole-disk throughput, IOPS, and busy time.
    pub const DISK_IO: Self = Self(1 << 3);
    /// Logical mounted filesystem capacities and utilization.
    pub const FILESYSTEMS: Self = Self(1 << 4);
    /// Per-interface network throughput, packet rates, errors, and link state.
    pub const NET_IO: Self = Self(1 << 5);
    /// Hardware temperatures, fan RPMs, and RAPL/hwmon power readings.
    pub const SENSORS: Self = Self(1 << 6);
    /// Primary battery charge, health, electrical draw, and cycle count.
    pub const BATTERY: Self = Self(1 << 7);
    /// Full process table with CPU/memory/I/O rates and PID-reuse discriminators.
    pub const PROCESSES: Self = Self(1 << 8);
    /// Live NPU utilization, memory, and frequency metrics.
    pub const NPU: Self = Self(1 << 9);
    /// Per-process GPU utilization, memory, and engine breakdowns.
    pub const GPU_PROCESSES: Self = Self(1 << 10);
    /// Linux Pressure Stall Information (PSI) for CPU, memory, and I/O.
    pub const PRESSURE: Self = Self(1 << 11);
    /// All supported live telemetry subsystems.
    pub const ALL: Self = Self(0x0FFF);

    /// Returns an empty [`LiveMask`].
    pub const fn empty() -> Self {
        Self::EMPTY
    }

    /// Returns `true` if every bit in `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the union of two masks.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl Default for LiveMask {
    fn default() -> Self {
        Self::ALL
    }
}

impl BitOr for LiveMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for LiveMask {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Configuration controlling optional live-telemetry probes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LiveOptions {
    /// Include `fuse.*` mounts in filesystem snapshots (disabled by default to avoid blocking).
    pub include_fuse: bool,
    /// Include loopback (`lo` / `lo0`) interfaces in network snapshots.
    pub include_loopback: bool,
}

impl LiveOptions {
    /// Creates default [`LiveOptions`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables or disables `fuse.*` filesystem inclusion.
    pub fn with_include_fuse(mut self, include_fuse: bool) -> Self {
        self.include_fuse = include_fuse;
        self
    }

    /// Enables or disables loopback interface inclusion.
    pub fn with_include_loopback(mut self, include_loopback: bool) -> Self {
        self.include_loopback = include_loopback;
        self
    }
}

/// Static hardware and OS metadata intended to be probed once at startup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct StaticHardware {
    /// Operating system name and version.
    pub os: String,
    /// Kernel version string, if available.
    pub kernel: Option<String>,
    /// System hostname, if available.
    pub hostname: Option<String>,
    /// CPU instruction set architecture (for example `"x86_64"` or `"aarch64"`).
    pub arch: String,
    /// CPU model brand string.
    pub cpu_brand: String,
    /// Core counts and optional P/E hybrid topology.
    pub cpu_topology: CpuTopology,
    /// Formatted CPU cache hierarchy summary, if available.
    pub cpu_cache: Option<String>,
    /// Overall `(min_khz, max_khz)` CPU frequency range, if available.
    pub cpu_freq_range_khz: Option<(u64, u64)>,
    /// Detected graphics adapters.
    pub gpus: Vec<crate::GpuInfo>,
    /// Detected Neural Processing Units (NPUs).
    pub npus: Vec<String>,
    /// Formatted physical memory DIMM summary, if available.
    pub dimm_info: Option<String>,
    /// Formatted descriptions of detected physical storage drives.
    pub physical_disks: Vec<String>,
    /// Total physical RAM in bytes.
    pub total_memory_bytes: u64,
    /// Total configured swap space in bytes.
    pub total_swap_bytes: u64,
}

impl StaticHardware {
    /// Probes static OS and hardware metadata once for reuse across live refresh ticks.
    pub fn detect() -> Self {
        let os = sysinfo::System::long_os_version()
            .ok()
            .or_else(|| sysinfo::System::name().ok())
            .unwrap_or_else(|| "Unknown OS".to_string());
        let kernel = sysinfo::System::kernel_version().ok();
        let hostname = sysinfo::System::host_name().ok();
        let arch = sysinfo::System::cpu_arch();

        let (cpu_brand, total_memory_bytes, total_swap_bytes) =
            match sysinfo::System::new_with_specifics(
                sysinfo::RefreshKind::nothing()
                    .with_cpu(crate::fetch::cpu::own_cpu_refresh_kind())
                    .with_memory(sysinfo::MemoryRefreshKind::nothing().with_ram().with_swap()),
            ) {
                Ok(sys) => (
                    crate::fetch::cpu::cpu_brand(sys.cpus()),
                    sys.total_memory(),
                    sys.total_swap(),
                ),
                Err(_) => ("Unknown CPU".to_string(), 0, 0),
            };

        Self {
            os,
            kernel,
            hostname,
            arch,
            cpu_brand,
            cpu_topology: cpu::detect_cpu_topology(),
            cpu_cache: crate::fetch::detect_cpu_cache(),
            cpu_freq_range_khz: crate::fetch::detect_cpu_freq_range(),
            gpus: crate::detect_gpus(),
            npus: crate::npu::detect_npus(),
            dimm_info: crate::memory::detect_physical_memory(),
            physical_disks: crate::disk::detect_physical_disks(),
            total_memory_bytes,
            total_swap_bytes,
        }
    }
}

/// One sampled frame of numeric live system telemetry.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct LiveSnapshot {
    /// Wall-clock capture timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// Seconds elapsed since the previous call to [`LiveCollector::sample_masked`] (`0.0` on first tick).
    pub elapsed_secs: f64,
    /// System uptime in seconds.
    pub uptime_secs: u64,
    /// 1-, 5-, and 15-minute load averages (omitted on Windows where PDH synthesizes zero).
    pub load_avg: Option<[f64; 3]>,
    /// CPU snapshot when [`LiveMask::CPU`] was requested.
    pub cpu: Option<CpuSnapshot>,
    /// Memory snapshot when [`LiveMask::MEMORY`] was requested.
    pub memory: Option<MemorySnapshot>,
    /// GPU snapshots when [`LiveMask::GPU`] was requested.
    pub gpus: Option<Vec<GpuLiveSnapshot>>,
    /// NPU snapshots when [`LiveMask::NPU`] was requested.
    pub npus: Option<Vec<NpuLiveSnapshot>>,
    /// Disk I/O snapshots when [`LiveMask::DISK_IO`] was requested.
    pub disk_io: Option<Vec<DiskIoSnapshot>>,
    /// Filesystem snapshots when [`LiveMask::FILESYSTEMS`] was requested.
    pub filesystems: Option<Vec<FilesystemSnapshot>>,
    /// Network I/O snapshots when [`LiveMask::NET_IO`] was requested.
    pub net_io: Option<Vec<NetIoSnapshot>>,
    /// Sensor readings when [`LiveMask::SENSORS`] was requested.
    pub sensors: Option<SensorsSnapshot>,
    /// Battery snapshot when [`LiveMask::BATTERY`] was requested and a battery is present.
    pub battery: Option<BatteryLiveSnapshot>,
    /// Process snapshots sorted by CPU desc when [`LiveMask::PROCESSES`] was requested.
    pub processes: Option<Vec<ProcessSnapshot>>,
    /// Linux Pressure Stall Information (PSI) snapshot when [`LiveMask::PRESSURE`] was requested.
    #[serde(default)]
    pub pressure: Option<PressureSnapshot>,
}

/// Stateful, zero-sleep telemetry collector intended to be ticked by a monitor loop.
pub struct LiveCollector {
    last_sample: Option<Instant>,
    cpu: cpu::CpuCollector,
    memory: memory::MemoryCollector,
    gpu: gpu::GpuCollector,
    npu: npu::NpuCollector,
    io: io::IoCollector,
    sensors: sensors::SensorsCollector,
    process: process::ProcessCollector,
}

impl Default for LiveCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveCollector {
    /// Creates a new [`LiveCollector`] with default [`LiveOptions`].
    pub fn new() -> Self {
        Self::with_options(LiveOptions::default())
    }

    /// Creates a new [`LiveCollector`] configured with `options`.
    pub fn with_options(options: LiveOptions) -> Self {
        let topology = cpu::detect_cpu_topology();
        Self {
            last_sample: None,
            cpu: cpu::CpuCollector::new(&topology),
            memory: memory::MemoryCollector::new(),
            gpu: gpu::GpuCollector::new(),
            npu: npu::NpuCollector::new(),
            io: io::IoCollector::new(options.include_fuse, options.include_loopback),
            sensors: sensors::SensorsCollector::new(),
            process: process::ProcessCollector::new(),
        }
    }

    /// Samples every telemetry subsystem enabled in [`LiveMask::ALL`].
    pub fn sample(&mut self) -> LiveSnapshot {
        self.sample_masked(LiveMask::ALL)
    }

    /// Samples only the telemetry subsystems selected by `mask`.
    pub fn sample_masked(&mut self, mask: LiveMask) -> LiveSnapshot {
        let now = Instant::now();
        let elapsed_secs = self
            .last_sample
            .map(|prev| now.saturating_duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);
        self.last_sample = Some(now);

        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let uptime_secs = sysinfo::System::uptime().unwrap_or(0);

        #[cfg(not(target_os = "windows"))]
        let load_avg = sysinfo::System::load_average()
            .ok()
            .map(|avg| [avg.one, avg.five, avg.fifteen]);
        #[cfg(target_os = "windows")]
        let load_avg = None;

        LiveSnapshot {
            timestamp_ms,
            elapsed_secs,
            uptime_secs,
            load_avg,
            cpu: mask.contains(LiveMask::CPU).then(|| self.cpu.sample()),
            memory: mask
                .contains(LiveMask::MEMORY)
                .then(|| self.memory.sample()),
            gpus: mask
                .contains(LiveMask::GPU)
                .then(|| self.gpu.sample(mask.contains(LiveMask::GPU_PROCESSES))),
            npus: mask.contains(LiveMask::NPU).then(|| self.npu.sample()),
            disk_io: mask
                .contains(LiveMask::DISK_IO)
                .then(|| self.io.sample_disk_io()),
            filesystems: mask
                .contains(LiveMask::FILESYSTEMS)
                .then(|| self.io.sample_filesystems()),
            net_io: mask
                .contains(LiveMask::NET_IO)
                .then(|| self.io.sample_net_io()),
            sensors: mask
                .contains(LiveMask::SENSORS)
                .then(|| self.sensors.sample_sensors()),
            battery: if mask.contains(LiveMask::BATTERY) {
                sensors::sample_battery_live()
            } else {
                None
            },
            processes: mask
                .contains(LiveMask::PROCESSES)
                .then(|| self.process.sample()),
            pressure: if mask.contains(LiveMask::PRESSURE) {
                pressure::sample_pressure_live()
            } else {
                None
            },
        }
    }
}

/// Reads an open pseudo-file into `buf` using fixed `chunk_size` reads (minimum 512 bytes),
/// avoiding `std::fs::read_to_string`'s `statx` and 32-byte doubling ramp on `st_size == 0` files.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_open_to_vec<R: std::io::Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    chunk_size: usize,
) -> std::io::Result<usize> {
    let chunk = chunk_size.max(512);
    buf.clear();
    let mut total = 0usize;
    loop {
        if buf.len() < total + chunk {
            buf.resize(total + chunk, 0);
        }
        match reader.read(&mut buf[total..]) {
            Ok(0) => {
                buf.truncate(total);
                return Ok(total);
            }
            Ok(n) => {
                total += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.truncate(total);
                return Err(e);
            }
        }
    }
}

/// Opens a Linux pseudo-file and reads its bytes into reusable `buf` with `chunk_size` reads.
#[cfg(target_os = "linux")]
pub(crate) fn read_pseudo_file_bytes(
    path: impl AsRef<std::path::Path>,
    buf: &mut Vec<u8>,
    chunk_size: usize,
) -> std::io::Result<usize> {
    let mut file = std::fs::File::open(path)?;
    read_open_to_vec(&mut file, buf, chunk_size)
}

/// Reads a single-record procfs file (`/proc/<pid>/stat`, `/proc/<pid>/io`, `/proc/uptime`,
/// `/proc/pressure/*`) in one `read(2)` when its length is strictly below `initial_cap`
/// (minimum 512 bytes), falling back to looping on the same open descriptor if full.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_single_record_from_open<R: std::io::Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    initial_cap: usize,
) -> std::io::Result<usize> {
    let cap = initial_cap.max(512);
    if buf.len() < cap {
        buf.resize(cap, 0);
    }
    let first = loop {
        match reader.read(&mut buf[..cap]) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.clear();
                return Err(e);
            }
        }
    };
    if first < cap {
        buf.truncate(first);
        return Ok(first);
    }
    let mut total = first;
    loop {
        if buf.len() < total + cap {
            buf.resize(total + cap, 0);
        }
        match reader.read(&mut buf[total..]) {
            Ok(0) => {
                buf.truncate(total);
                return Ok(total);
            }
            Ok(n) => {
                total += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.truncate(total);
                return Err(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_serialize<T: Serialize>() {}
    fn assert_default<T: Default>() {}

    #[derive(Debug)]
    struct KeySerErr(String);

    impl std::fmt::Display for KeySerErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for KeySerErr {}

    impl serde::ser::Error for KeySerErr {
        fn custom<T: std::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    struct StructKeyCollector(Vec<&'static str>);

    impl serde::ser::SerializeStruct for StructKeyCollector {
        type Ok = Vec<&'static str>;
        type Error = KeySerErr;

        fn serialize_field<T: ?Sized + Serialize>(
            &mut self,
            key: &'static str,
            _value: &T,
        ) -> Result<(), Self::Error> {
            self.0.push(key);
            Ok(())
        }

        fn skip_field(&mut self, _key: &'static str) -> Result<(), Self::Error> {
            Ok(())
        }

        fn end(self) -> Result<Self::Ok, Self::Error> {
            Ok(self.0)
        }
    }

    struct StructKeyRecorder;

    impl serde::Serializer for StructKeyRecorder {
        type Ok = Vec<&'static str>;
        type Error = KeySerErr;
        type SerializeSeq = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeTuple = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeTupleStruct = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeTupleVariant = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeMap = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeStruct = StructKeyCollector;
        type SerializeStructVariant = serde::ser::Impossible<Self::Ok, Self::Error>;

        fn serialize_struct(
            self,
            _name: &'static str,
            len: usize,
        ) -> Result<Self::SerializeStruct, Self::Error> {
            Ok(StructKeyCollector(Vec::with_capacity(len)))
        }

        fn serialize_bool(self, _: bool) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_i8(self, _: i8) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_i16(self, _: i16) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_i32(self, _: i32) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_i64(self, _: i64) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_u8(self, _: u8) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_u16(self, _: u16) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_u32(self, _: u32) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_u64(self, _: u64) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_f32(self, _: f32) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_f64(self, _: f64) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_char(self, _: char) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_str(self, _: &str) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
        ) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: &T,
        ) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> Result<Self::Ok, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleStruct, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleVariant, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStructVariant, Self::Error> {
            Err(KeySerErr("expected struct".into()))
        }
    }

    pub(crate) fn serialized_struct_keys<T: Serialize>(value: &T) -> Vec<&'static str> {
        value
            .serialize(StructKeyRecorder)
            .expect("top-level value must serialize as a struct")
    }

    #[test]
    fn public_live_types_implement_default() {
        assert_default::<crate::BatteryState>();
        assert_default::<BatteryLiveSnapshot>();
        assert_default::<GpuEngineKind>();
        assert_default::<GpuEngineSnapshot>();
        assert_default::<GpuProcessKind>();
        assert_default::<GpuProcessSnapshot>();
        assert_default::<ProcessDetail>();
        assert_default::<ProcessEnvVar>();
        assert_default::<ProcessSocket>();
        assert_default::<PressureSnapshot>();
        assert_default::<PsiAverages>();
        assert_default::<PsiResource>();
        assert_default::<SocketProtocol>();
        assert_default::<SocketState>();
        assert_default::<WifiLinkSnapshot>();
        assert_eq!(crate::BatteryState::default(), crate::BatteryState::Unknown);
        assert_eq!(GpuEngineKind::default(), GpuEngineKind::Other);
        assert_eq!(GpuProcessKind::default(), GpuProcessKind::Unknown);
    }

    #[test]
    fn public_live_types_implement_serialize() {
        assert_serialize::<StaticHardware>();
        assert_serialize::<LiveSnapshot>();
        assert_serialize::<CpuTopology>();
        assert_serialize::<CpuSnapshot>();
        assert_serialize::<MemorySnapshot>();
        assert_serialize::<ZramSnapshot>();
        assert_serialize::<GpuEngineKind>();
        assert_serialize::<GpuEngineSnapshot>();
        assert_serialize::<GpuProcessKind>();
        assert_serialize::<GpuProcessSnapshot>();
        assert_serialize::<GpuLiveSnapshot>();
        assert_serialize::<NpuLiveSnapshot>();
        assert_serialize::<DiskIoSnapshot>();
        assert_serialize::<FilesystemSnapshot>();
        assert_serialize::<NetIoSnapshot>();
        assert_serialize::<SensorsSnapshot>();
        assert_serialize::<BatteryLiveSnapshot>();
        assert_serialize::<ProcessState>();
        assert_serialize::<ProcessSnapshot>();
        assert_serialize::<ProcessDetail>();
        assert_serialize::<ProcessEnvVar>();
        assert_serialize::<ProcessSocket>();
        assert_serialize::<PressureSnapshot>();
        assert_serialize::<PsiAverages>();
        assert_serialize::<PsiResource>();
        assert_serialize::<SocketProtocol>();
        assert_serialize::<SocketState>();
        assert_serialize::<WifiLinkSnapshot>();
    }

    #[test]
    fn live_mask_operations_work() {
        let mask = LiveMask::CPU | LiveMask::MEMORY;
        assert!(mask.contains(LiveMask::CPU));
        assert!(mask.contains(LiveMask::MEMORY));
        assert!(!mask.contains(LiveMask::GPU));
        assert_eq!(mask & LiveMask::CPU, LiveMask::CPU);
        assert_eq!(LiveMask::empty(), LiveMask::EMPTY);
        assert!(LiveMask::ALL.contains(LiveMask::GPU_PROCESSES));
        assert!(!LiveMask::GPU.contains(LiveMask::GPU_PROCESSES));
        assert!(LiveMask::ALL.contains(LiveMask::PRESSURE));
        assert!(!LiveMask::CPU.contains(LiveMask::PRESSURE));
        let both = LiveMask::GPU | LiveMask::GPU_PROCESSES;
        assert!(both.contains(LiveMask::GPU));
        assert!(both.contains(LiveMask::GPU_PROCESSES));
    }

    #[test]
    fn static_hardware_and_masked_collector_round_trip() {
        let hw = StaticHardware::detect();
        assert!(!hw.os.is_empty());
        assert!(!hw.arch.is_empty());

        let mut collector = LiveCollector::new();
        let first = collector.sample_masked(LiveMask::CPU | LiveMask::MEMORY);
        assert_eq!(first.elapsed_secs, 0.0);
        assert!(first.cpu.is_some());
        assert!(first.memory.is_some());
        assert!(first.gpus.is_none());
        assert!(first.disk_io.is_none());

        let second = collector.sample_masked(LiveMask::CPU | LiveMask::MEMORY);
        assert!(second.elapsed_secs >= 0.0);
        assert!(second.memory.unwrap().total_bytes > 0);
    }

    #[test]
    fn live_collector_all_subsystems_round_trip() {
        let hw = StaticHardware::detect();
        assert!(!hw.os.is_empty());

        let mut collector = LiveCollector::new();
        let first = collector.sample();
        assert!(first.cpu.is_some());
        assert!(first.memory.is_some());
        assert!(first.gpus.is_some());
        assert!(first.npus.is_some());
        assert!(first.disk_io.is_some());
        assert!(first.filesystems.is_some());
        assert!(first.net_io.is_some());
        assert!(first.sensors.is_some());
        assert!(first.processes.is_some());

        std::thread::sleep(std::time::Duration::from_millis(25));
        let second = collector.sample();
        assert!(second.elapsed_secs > 0.0);
        let cpu = second.cpu.expect("cpu snapshot");
        assert!(cpu.total.total_pct.is_finite());
        assert!(second.memory.expect("memory snapshot").total_bytes > 0);
        if let Some(gpus) = second.gpus {
            for gpu in gpus {
                for engine in gpu.engines {
                    assert!(!engine.name.is_empty());
                    assert!(
                        (0.0..=100.0).contains(&engine.util_pct),
                        "out-of-range engine util: {engine:?}"
                    );
                }
                for proc_snap in gpu.processes {
                    assert!(proc_snap.pid > 0);
                    if let Some(pct) = proc_snap.util_pct {
                        assert!(
                            (0.0..=100.0).contains(&pct),
                            "out-of-range gpu process util: {proc_snap:?}"
                        );
                    }
                    for engine in proc_snap.engines {
                        assert!(!engine.name.is_empty());
                        assert!(
                            (0.0..=100.0).contains(&engine.util_pct),
                            "out-of-range gpu process engine util: {engine:?}"
                        );
                    }
                }
            }
        }
        if let Some(npus) = second.npus {
            for npu in npus {
                assert!(!npu.name.is_empty());
                if let Some(pct) = npu.util_pct {
                    assert!(pct <= 100);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(sensors) = second.sensors {
                for temp in sensors.temperatures {
                    assert!(
                        !temp.label.eq_ignore_ascii_case("pmu tcal"),
                        "PMU tcal calibration sensor must be filtered: {temp:?}"
                    );
                    if temp.label.to_ascii_lowercase().contains("nand") {
                        assert_eq!(temp.category, SensorCategory::Storage);
                    }
                }
            }
            if let Some(filesystems) = second.filesystems {
                if let Some(root) = filesystems.iter().find(|f| f.mount_point == "/") {
                    assert!(
                        !filesystems.iter().any(|f| {
                            f.mount_point == "/System/Volumes/Data"
                                && f.fs_type.eq_ignore_ascii_case("apfs")
                                && f.total_bytes == root.total_bytes
                        }),
                        "duplicate APFS /System/Volumes/Data should be deduplicated: {filesystems:?}"
                    );
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_collector_is_send_on_macos() {
        fn assert_send<T: Send>() {}
        assert_send::<LiveCollector>();
    }

    struct MockReader {
        data: Vec<u8>,
        pos: usize,
        max_chunk: usize,
        eintr_once: bool,
        reads: usize,
    }

    impl std::io::Read for MockReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            if self.eintr_once {
                self.eintr_once = false;
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
            }
            let remaining = self.data.len().saturating_sub(self.pos);
            let n = remaining.min(out.len()).min(self.max_chunk);
            out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn read_open_to_vec_reads_multi_chunk_handles_eintr_and_reuses_buf() {
        let mut buf = b"stale-previous-contents".to_vec();
        let payload = vec![b'x'; 1200];
        let mut reader = MockReader {
            data: payload.clone(),
            pos: 0,
            max_chunk: 512,
            eintr_once: true,
            reads: 0,
        };
        let n = read_open_to_vec(&mut reader, &mut buf, 16).unwrap();
        assert_eq!(n, 1200);
        assert_eq!(buf, payload);

        let mut short_reader = MockReader {
            data: b"ok".to_vec(),
            pos: 0,
            max_chunk: 512,
            eintr_once: false,
            reads: 0,
        };
        let n2 = read_open_to_vec(&mut short_reader, &mut buf, 512).unwrap();
        assert_eq!(n2, 2);
        assert_eq!(buf, b"ok");
    }

    #[test]
    fn read_single_record_from_open_single_shot_and_overflow() {
        let mut buf = Vec::new();
        let mut short_reader = MockReader {
            data: b"123 (test) S 1\n".to_vec(),
            pos: 0,
            max_chunk: 1024,
            eintr_once: false,
            reads: 0,
        };
        let n = read_single_record_from_open(&mut short_reader, &mut buf, 512).unwrap();
        assert_eq!(n, 15);
        assert_eq!(short_reader.reads, 1);
        assert_eq!(&buf[..n], b"123 (test) S 1\n");

        let mut eintr_reader = MockReader {
            data: b"hello".to_vec(),
            pos: 0,
            max_chunk: 1024,
            eintr_once: true,
            reads: 0,
        };
        let n_eintr = read_single_record_from_open(&mut eintr_reader, &mut buf, 512).unwrap();
        assert_eq!(n_eintr, 5);
        assert_eq!(eintr_reader.reads, 2);
        assert_eq!(&buf[..n_eintr], b"hello");

        let payload = vec![b'a'; 1200];
        let mut overflow_reader = MockReader {
            data: payload.clone(),
            pos: 0,
            max_chunk: 1024,
            eintr_once: false,
            reads: 0,
        };
        let n_over = read_single_record_from_open(&mut overflow_reader, &mut buf, 512).unwrap();
        assert_eq!(n_over, 1200);
        assert_eq!(buf, payload);
        assert!(overflow_reader.reads >= 3);
    }
}
