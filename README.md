# retch-sysinfo

[![Crates.io](https://img.shields.io/crates/v/retch-sysinfo.svg)](https://crates.io/crates/retch-sysinfo)
[![Documentation](https://docs.rs/retch-sysinfo/badge.svg)](https://docs.rs/retch-sysinfo)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

A fast, concurrent, cross-platform hardware, system information, and live telemetry library powering [**retch**](https://github.com/l1a/retch) and [**tach**](https://github.com/l1a/tach).

Standalone repository: [`l1a/retch-sysinfo`](https://github.com/l1a/retch-sysinfo). Originally extracted from `retch-cli` to allow reuse as a zero-unnecessary-subprocess system probing library on Linux, macOS, and Windows.

---

## Features

- **High-Performance & Concurrent**: Probes run in parallel using scoped threads for minimal latency.
- **Minimal Subprocesses**: Native Win32 FFI / WinRT COM on Windows, a direct binary D-Bus socket client on Linux, and Objective-C runtime / IOKit / SystemConfiguration FFI on macOS, instead of slow shell and interpreter forks. The few remaining spawns (for example `btrfs`, `zpool`, `dmidecode`, or a shell's own version query) run only when their field is requested.
- **Comprehensive Hardware & OS Detection**:
  - **CPU**: Model name, physical/logical core count, P/E hybrid topology, frequency ranges, and cache sizes (L1/L2/L3).
  - **GPU & VRAM**: Detects multiple graphics cards (AMD, NVIDIA, Intel, Apple Silicon, Qualcomm) plus live utilization, VRAM usage (`gpu_usage` via sysfs/NVML, IOKit `IOAccelerator`, and Windows WDDM `D3DKMT` + optional `nvml.dll`), per-engine live breakdown (`GpuEngineKind`/`GpuEngineSnapshot` via Linux DRM `fdinfo` + `amdgpu` sysfs/`gpu_metrics` v3.0, NVML encoder/decoder, macOS `Renderer`/`Tiler`, and Windows WDDM `D3DKMT`), and per-process GPU telemetry (`LiveMask::GPU_PROCESSES`, `GpuProcessKind`/`GpuProcessSnapshot` via Linux DRM `fdinfo` + legacy `drm-memory-*`, NVML running processes + utilization, Windows WDDM `D3DKMT` `PROCESS_*` stats, and macOS `IOAccelerator` `IOUserClient` `AppUsage`/`accumulatedGPUTime`).
  - **NPU**: Detects dedicated NPUs (`npu`) and live utilization (`npu_usage` via macOS `IOReport` `RTBuddy(ANE)` residency, Linux `intel_vpu` sysfs / `amdxdna` DRM `fdinfo` / `amdgpu` `gpu_metrics` v3.0 `average_ipu_activity`, and Windows WDDM `D3DKMT` `IncludeComputeOnly` MCDM; `LiveMask::NPU` / `NpuLiveSnapshot` in feature `live`).
  - **Graphics APIs & Hardware Codecs**: Vulkan, OpenGL and OpenCL versions from the installed loaders, plus hardware video decode/encode capabilities (`codec`).
  - **I/O & Process Telemetry**: Disk and network throughput plus top processes (`top`) sampled over the collection window, Linux Pressure Stall Information (`LiveMask::PRESSURE`, `PressureSnapshot`, `PsiResource`, `PsiAverages`), cgroup-derived `systemd_unit`/`container` metadata on `ProcessDetail`, and local timestamp formatting (`datetime`).
  - **Displays**: Multi-monitor resolution, refresh rates, and model/vendor names parsed from raw EDID binaries.
  - **Memory & Storage**: RAM capacity/usage (including Linux `cached_bytes`/`buffers_bytes`/`slab_reclaimable_bytes`, macOS Activity-Monitor-style `app_bytes`/`wired_bytes`/`compressed_bytes`/`cached_bytes`, and Windows disjoint Standby `cached_bytes` / Free+Zero `free_bytes` `Option<u64>` breakdowns), swap, physical DIMM speeds/types (SMBIOS/dmidecode), physical disks, NVMe/SATA/HDD identification, Btrfs subvolumes, and ZFS pools.
  - **Network & Wi-Fi**: Active default-route interface, local IPs, DNS domain/search scopes, Wi-Fi SSID/BSSID/channel/band/rate.
  - **Peripherals & Environment**: Audio servers/devices, Bluetooth controller status & connected devices, Battery health/cycle counts/live electricals (Linux, macOS, Windows), Power adapters & profiles (`power`), unprivileged live sensors (Linux `hwmon`/RAPL, macOS `AppleSMC`, Windows `PerfLib v2` ACPI thermal zones / `StorageDeviceTemperatureProperty` / `D3DKMT` GPU temps & fan RPMs / `GUID_DEVICE_ENERGY_METER` RAPL rails), Webcams/cameras, Gamepads/controllers, Input devices (Keyboards, Mice, Touchpads), TPM versions, Virtualization/containers/sandboxes (`virtualization`), and OS security posture (`security`: Secure Boot, SELinux/AppArmor, root LUKS/dm-crypt, SIP/FileVault, HVCI/BitLocker).
  - **Media & Player**: Active media player name, playback status, and track metadata (artist, title, album).
  - **Desktop Environment**: DE, Window Manager, Login Manager, UI Theme, Icons, Cursor, Terminal (including Windows Terminal and its package version), Shell, and Weather.

---

## Usage

Add `retch-sysinfo` to your `Cargo.toml`:

```toml
[dependencies]
retch-sysinfo = "0.4"
```

To depend only on the numeric live-telemetry engine without bundled C SQLite (used for Linux RPM package counting):

```toml
[dependencies]
retch-sysinfo = { version = "0.4", default-features = false, features = ["live"] }
```

### Live Telemetry Example

```rust,no_run
# #[cfg(feature = "live")]
# fn main() {
use retch_sysinfo::live::{LiveCollector, StaticHardware};

let hw = StaticHardware::detect();
println!("{} ({} logical cores)", hw.cpu_brand, hw.cpu_topology.logical_cores);

let mut collector = LiveCollector::new();
let snap = collector.sample();
println!(
    "RAM used: {} / {} bytes ({} processes)",
    snap.memory.unwrap().used_bytes,
    hw.total_memory_bytes,
    snap.processes.unwrap_or_default().len()
);
# }
# #[cfg(not(feature = "live"))]
# fn main() {}
```

### Basic Example

```rust,no_run
use retch_sysinfo::{CollectOptions, SystemInfo};

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Collect every field; set `fields: Some(vec![...])` to probe only some of them.
    let options = CollectOptions::default();

    // Probe system information concurrently.
    let info = SystemInfo::collect(options)?;

    println!("OS: {}", info.os);
    println!("CPU: {}", info.cpu);
    println!("Memory: {}", info.memory);
    if let Some(kernel) = &info.kernel {
        println!("Kernel: {kernel}");
    }
    Ok(())
}
```

This example is compiled as a doctest, so it cannot quietly stop compiling again.

---

## Modules

`retch-sysinfo` exposes a focused public module surface; all other subsystem probes (CPU topology, storage, displays, audio, input, power, security, virtualization, shell/terminal/WM, etc.) are accessed through `SystemInfo::collect` / `SystemInfo::collect_with_state` using `CollectOptions::with_fields(...)`:

| Module | Description |
| :--- | :--- |
| [`battery`](https://docs.rs/retch-sysinfo/latest/retch_sysinfo/battery/) | Battery status, charge level, health, time remaining, and identity (`BatteryInfo`, `BatteryState`, `get_battery_info`) |
| [`fetch`](https://docs.rs/retch-sysinfo/latest/retch_sysinfo/fetch/) | Core orchestrator (`SystemInfo`, `CollectOptions`, `CollectState`, `TempUnit`) |
| [`gpu`](https://docs.rs/retch-sysinfo/latest/retch_sysinfo/gpu/) | GPU model detection and VRAM reporting (`GpuInfo`, `detect_gpus`) |
| [`gpu_api`](https://docs.rs/retch-sysinfo/latest/retch_sysinfo/gpu_api/) | Vulkan, OpenGL, and OpenCL API versions via the platform loaders (`GpuApis`, `detect_gpu_apis`) |
| [`live`](https://docs.rs/retch-sysinfo/latest/retch_sysinfo/live/) | Numeric, stateful live-telemetry engine behind feature `live` (`StaticHardware`, `LiveCollector`, `LiveMask`, `LiveSnapshot`, OS-accurate `Option` breakdown fields omitted from JSON when unsupported, `MemorySnapshot`, `CpuUsage`, `GpuEngineKind`, `GpuEngineSnapshot`, `GpuProcessKind`, `GpuProcessSnapshot`, `NpuLiveSnapshot`, `PressureSnapshot`, `PsiAverages`, `PsiResource`, `ProcessDetail` incl. `sockets_readable`, `ProcessEnvVar`, `ProcessSocket` incl. optional TCP bytes/RTT/retransmits & queue depths, `ProcessUnixSocket`, `SocketProtocol`, `SocketState`, `inspect_process`, `inspect_process_env`) |
| [`media`](https://docs.rs/retch-sysinfo/latest/retch_sysinfo/media/) | Active media player and playback track metadata (`MediaInfo`, `detect_media`, `detect_media_info`) |
| [`network`](https://docs.rs/retch-sysinfo/latest/retch_sysinfo/network/) | Network interfaces, active IP/interface, DNS, domain, and Wi-Fi link status (`NetworkInterface`, `detect_*`) |
| [`weather`](https://docs.rs/retch-sysinfo/latest/retch_sysinfo/weather/) | Weather temperature units (`WeatherUnit`) |

---

## License

This project is licensed under the **GPL-3.0-or-later** license. See [LICENSE](https://github.com/l1a/retch-sysinfo/blob/main/LICENSE) for details.
