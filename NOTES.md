# NOTES.md

Standing project state for **retch-sysinfo**: architecture, public API surface, consumers, and hard-won platform lessons.
**Not a changelog:** Per-release history lives in `git log` (extracted from `crates/sysinfo` in `l1a/retch` at `c9231be`). Add entries only when a change alters enduring behaviour or leaves behind a rule.

---

## 1. Project Overview
- **Name:** `retch-sysinfo` (on crates.io)
- **Repository:** `https://github.com/l1a/retch-sysinfo` (extracted from `l1a/retch` `crates/sysinfo` at `c9231be`)
- **Consumers:** [`l1a/retch`](https://github.com/l1a/retch) (`retch-cli`) and [`l1a/tach`](https://github.com/l1a/tach)
- **Goal:** Fast, concurrent, cross-platform system information and live telemetry library for Linux, macOS, and Windows with no `clap` dependency and zero unnecessary subprocesses.
- **License:** GPL-3.0-or-later

---

## 2. Module Layout

```
src/
  lib.rs              ← public API surface, root re-exports, `#![doc = include_str!("../README.md")]`
  fetch/              ← concurrently-scoped probe orchestration, CPU/system/time helpers
  live/               ← stateful numeric live-telemetry engine behind feature `live`
  macos_ffi.rs        ← macOS FFI (CF, IOKit, CoreAudio, CG, CoreWLAN, ObjC, IOReport, AppleSMC)
  proc_tree.rs        ← direct Linux /proc reads (procs, audio, shell, terminal, top)
  http.rs             ← shared IPv4-first plain HTTP/1.1 client with curl fallback
  win_d3dkmt.rs       ← Windows WDDM D3DKMT GPU/NPU detection and live telemetry
  win_iftable.rs      ← Windows GetIfTable2 + GetUnicastIpAddressTable interface enumeration
  win_reg.rs          ← Windows registry helpers
  win_sensors.rs      ← Windows unprivileged PerfLib v2 / Storage / D3DKMT / Energy Meter sensors
  win_setupapi.rs     ← Windows SetupAPI device enumeration
  win_users.rs        ← Windows logged-in user count (WTS API)
  battery.rs, gpu.rs, gpu_api.rs, gpu_usage.rs, npu.rs, npu_usage.rs,
  network.rs, media.rs, weather.rs, memory.rs, disk.rs, theme.rs, ...
build.rs              ← macOS framework link directives
```

---

## Current State (v0.4.5)

- Next release `0.4.5` staggers `ci-macos.yml` to a 4× daily UTC schedule (`45 2,8,14,20 * * *`) with `cancel-in-progress: false`, so a delayed schedule no longer cancels an in-progress macOS CI run. GitHub still keeps only one pending run per concurrency group, so a newer queued run replaces an older pending one; forced `workflow_dispatch` runs use a per-run group and are unaffected.
- Prior release `0.4.4` (`1e5287c`, released & published to crates.io) updates `Cargo.lock` dependencies (folding Dependabot #13: `libc 0.2.192`, plus `cc 1.16.0`, `proc-macro2 1.0.112`, `smallvec 1.16.7`, `syn 3.0.11`, `thiserror 2.0.24`) and restores macOS 26+ Bluetooth power-state detection via `libSystem`'s `notify_register_check` / `notify_get_state` (`com.apple.bluetooth.state` / `com.apple.bluetooth.power`, keeping `None` when unposted and skipping `pairedDevices` when powered off).
- Prior release `0.4.3` (`12a1d7d`, released & published to crates.io) expands static and idle Linux/NVML GPU engine enumeration (`src/live/gpu.rs`): `read_linux_static_gpu_engines` adds Intel `xe` (`<dev>/tile*/gt*/engines/*`) and AMD `amdgpu` (`<dev>/ip_discovery/die/*/*`, ignoring non-engine blocks, mapping `UVD` to unified `Media` on VCN-era dies that lack a sibling `VCE` block and to split `Decode` only when `VCE` is present), `sample_linux`/`collect_drm_client_engine_classes` seed all observed DRM `fdinfo` engine classes at `0.0%` even on tick 0 or for brand-new clients (keeping `util_pct` derived before seeding so un-read cards stay `None`), `merge_linux_gpu_engines` suppresses static `Media` when split `VideoDecode`/`VideoEncode` exist while suppressing measured `vcn_busy_pct` only when live split `Decode`/`Encode` engines are present, and `ExtendedNvml` optionally queries `nvmlDeviceGetJpgUtilization` (`JPEG`).
- Prior release `0.4.2` (`b1495a3`, released & published to crates.io) deduplicates Linux Dell WMI fan channels in `parse_hwmon_in` (`coalesce_dell_wmi_fans` in `src/live/sensors.rs`): when both `dell_ddv` and `dell_smm` expose the same `fanN` stem, they are coalesced into one `FanReading` preserving `dell_ddv`'s label and borrowing `max_rpm` (plus fallback label/RPM when `dell_ddv` lacks them) from `dell_smm`, while leaving unmatched channels and other chips untouched.
- Prior release `0.4.1` (`ac19550`, released & published to crates.io) adds native unprivileged Windows live CPU breakdown, scheduler rates, disjoint memory breakdown, and process thread counts (no breaking schema changes): `NtQuerySystemInformation` class `8` (`SystemProcessorPerformanceInformation`) populates per-core and aggregate `user_pct`, `system_pct` (`KernelTime - IdleTime - DpcTime - InterruptTime`), `irq_pct`, `softirq_pct` (DPC), and `interrupts_per_sec` (with `u32` wraparound and `sample_sysinfo()` fallback), class `2` (`SystemPerformanceInformation`, offset `0x128`) populates `context_switches_per_sec`, `K32GetPerformanceInfo` + class `80` (`SystemMemoryListInformation`) split `available_bytes` disjointly into `cached_bytes` (Standby) and `free_bytes` (Free + Zero) without double-counting `SystemCache` (leaving `app_bytes`/`wired_bytes`/`compressed_bytes` `None`), and `CreateToolhelp32Snapshot` (`Process32FirstW`/`Process32NextW`) populates `ProcessSnapshot.threads`.
- Prior release `0.4.0` (`86366ac`, released & published to crates.io) converts OS-specific `MemorySnapshot` (`cached_bytes`, `buffers_bytes`, `slab_reclaimable_bytes`) and `CpuUsage` (`user_pct`, `nice_pct`, `system_pct`, `iowait_pct`, `irq_pct`, `softirq_pct`, `steal_pct`) breakdown fields to `Option<...>` with `#[serde(skip_serializing_if = "Option::is_none")]` (also applied to `active_bytes`, `inactive_bytes`, `shared_bytes`) so unsupported OS counters are cleanly omitted from JSON output, adds Activity-Monitor-style macOS VM memory fields (`app_bytes`, `wired_bytes`, `compressed_bytes`, plus `cached_bytes = external + purgeable` and `used_bytes = (app + wired + compressed).min(total_bytes)` from a single atomic `host_statistics64` call), and preserves OS-consistent `Some(0.0)` / `None` CPU keys across tick 0 and zero-delta samples via `zero_linux_cpu_usage` / `zero_macos_cpu_usage`.
- Prior release `0.3.14` (`4da3c5c`, released & published to crates.io) adds deduplicated named Unix domain socket endpoints (`ProcessUnixSocket`, `ProcessDetail.unix_socket_entries` with `#[serde(default)]`) alongside the existing `unix_sockets: Option<u32>` count: Linux queries unprivileged `NETLINK_SOCK_DIAG` (`AF_UNIX`, `UDIAG_SHOW_NAME | UDIAG_SHOW_PEER`) when the target shares `/proc/self/ns/net` (resolving both server bound/abstract paths and connected client peer paths) with `/proc/<pid>/net/unix` fallback (preserving paths containing spaces), and macOS decodes XNU `un_sockinfo` (`pri_un`) `unsi_addr` + `unsi_caddr` from already-fetched `SocketFdInfo` buffers.
- Prior release `0.3.13` (`a378adf`, released & published to crates.io) optimizes Linux live-telemetry collection overhead: caches discovered DRM `fdinfo` `(pid, fd)` client descriptors (`DrmFdinfoScanner`, full discovery every `3s` with `GPU_PROCESSES` or `5s` in the background, immediate rescan on `false -> true`, and `libc::readlink` prefix checks), skips guaranteed `EACCES` `/proc/<pid>/io` opens for non-root callers by checking both `/proc/<pid>` dir UID and `fstat(/proc/<pid>/stat)` UID (while keeping dir UID for `ProcessSnapshot.uid`), and replaces `std::fs::read_to_string` on hot `/proc` and `cpufreq` pseudo-files with reusable pre-sized byte readers (`read_pseudo_file_bytes` / `read_single_record_from_open`) plus eliminated per-tick `curr_clients.clone()` in `GpuCollector`.
- Prior release `0.3.12` (`c5188de`, released & published to crates.io) bumped `anthropics/claude-code-action` to `1.0.298` (`bbf0250c`), updated `Cargo.lock` dependencies (`cc 1.15.0`), added Linux Pressure Stall Information (PSI) sampling (`LiveMask::PRESSURE`, `PressureSnapshot`, `PsiResource`, `PsiAverages` from `/proc/pressure/{cpu,memory,io}`), and derived secret-free Linux cgroup `systemd_unit` and `container` metadata on `ProcessDetail`.
- Prior release `0.3.11` (`1f45b40`, released & published to crates.io) switched NVML memory queries to `nvmlDeviceGetMemoryInfo_v2` (with unversioned v1 fallback so GSP firmware `reserved` VRAM is excluded from `used`, matching `nvidia-smi`) and keeps per-process NVML `GFX`/`Compute` engine rows stable at `0.0%` on idle ticks when `nvmlDeviceGetProcessUtilization` returns `NVML_ERROR_NOT_FOUND` or no newer sample.
- Prior release `0.3.10` (`c0cdfbf`) added opt-in, PID-reuse-safe process environment inspection (`inspect_process_env` / `ProcessEnvVar`, kept separate from `ProcessDetail` and `LiveSnapshot` so secrets never enter headless JSON or polling) and cross-platform per-process network socket telemetry (`ProcessDetail.sockets: Vec<ProcessSocket>`, `ProcessDetail.unix_sockets: Option<u32>`, `SocketProtocol`, `SocketState`).
- **Public API surface (`0.x`):** 8 curated public modules (`battery`, `fetch`, `gpu`, `gpu_api`, `live`, `media`, `network`, `weather`) with root re-exports (`CollectOptions::new()` + builders, `SystemInfo: Default`, `NetworkInterface::new()` + `Default`, serde-enabled `WeatherUnit` with `c`/`f` aliases and `as_str()`, serde-enabled `BatteryState` with `Default` + `NotCharging`, and `GpuInfo`), `#[non_exhaustive]` on public structs/enums, 4 `#[doc(hidden)] pub` compatibility modules (`audio`, `camera`, `display`, `gamepad`), and internal OS probe modules scoped `pub(crate)` with target-OS + `test` `#[cfg]` guards.
- **Cargo features (`default = ["packages", "live"]`):**
  - `packages`: gates optional bundled `rusqlite` RPM SQLite counting so pure-Rust live-telemetry consumers can build with `default-features = false, features = ["live"]`.
  - `live`: exposes `StaticHardware`, `LiveCollector` (`!Send` due to internal NVML `DlGuard`), `LiveMask`, `LiveOptions`, numeric `serde::Serialize` snapshots for CPU (with P/E topology including Apple Silicon `IODeviceTree:/cpus` `cluster-type` mapping and live per-core E/P frequencies), memory/ZRAM (with Linux `cached_bytes`/`buffers_bytes`/`slab_reclaimable_bytes` and macOS `host_statistics64` `app_bytes`/`wired_bytes`/`compressed_bytes`/`cached_bytes` `Option<u64>` VM breakdown, plus OS-accurate `Option<f32>` `CpuUsage` breakdown fields omitted from JSON when unsupported), D3cold-safe GPU (with per-engine `GpuEngineKind`/`GpuEngineSnapshot` and per-process `LiveMask::GPU_PROCESSES` / `GpuProcessKind` / `GpuProcessSnapshot` across Linux DRM `fdinfo` + legacy `drm-memory-*`, NVML, Windows WDDM `D3DKMT` `PROCESS_*`, and macOS `IOAccelerator` `IOUserClient` `AppUsage`/`accumulatedGPUTime`), NPU (`LiveMask::NPU` / `NpuLiveSnapshot`), Linux PSI (`LiveMask::PRESSURE` / `PressureSnapshot` / `PsiResource` / `PsiAverages`), disk I/O + filesystems (deduplicating APFS `/System/Volumes/Data` against `/`), network I/O (including tunnel `operstate=unknown` + `carrier=1`), unprivileged sensors (Linux `hwmon`/RAPL/`BAT*`, macOS `AppleSMC` fans/rails, Windows `PerfLib v2` / `StorageDeviceTemperatureProperty = 52` / `D3DKMT` / `GUID_DEVICE_ENERGY_METER`, non-Linux `TempReading::high_c` left `None`), battery (including Windows `IOCTL_BATTERY_QUERY_STATUS` electricals and `CycleCount`), live process table (`LiveMask::PROCESSES`), on-demand PID-reuse-safe `inspect_process` / `ProcessDetail` (including Linux cgroup-derived `systemd_unit`/`container` metadata, per-process TCP/UDP sockets across Linux `/proc/<pid>/net/*`, macOS `PROC_PIDFDSOCKETINFO`, and Windows `GetExtendedTcpTable`/`GetExtendedUdpTable`, plus Unix socket counts and deduplicated named Unix domain socket endpoints (`ProcessUnixSocket`, `unix_socket_entries`) via Linux `NETLINK_SOCK_DIAG` + `/proc/<pid>/net/unix` fallback and macOS `un_sockinfo` (`pri_un`)), opt-in PID-reuse-safe `inspect_process_env` / `ProcessEnvVar` (Linux `/proc/<pid>/environ`, macOS `KERN_PROCARGS2`, Windows `sysinfo` PEB environ with access-denied check), and PID-reuse-safe `send_process_signal`.
- **CI & Tooling:** GitHub Actions `ci.yml` (`lints`, 5-platform `test` matrix across all 3 feature combinations incl. doctests, `CI OK` gate), `ci-macos.yml` (4× daily staggered cron + `workflow_dispatch`), `security.yml` (`cargo audit`), `claude-code-review.yml` + `claude.yml`, and weekly Dependabot. Pure library — no distro packaging.

---

## 3. Hard-Won Lessons & Platform Gotchas

### Testing & Design Conventions
- **Purity & fixtures:** Split every probe into a pure parser/formatter (tested with captured real fixtures) + thin OS I/O wrapper. Asymmetric fixtures (`2P + 6E`, not `4P + 4E`) catch swapped orderings.
- **FFI struct safety:** Guard FFI structs with `size_of` + `offset_of!` assertions.
- **Under-reporting rule:** Omit unknown fields rather than guessing (and never report `sysinfo::Component::max()` session peaks as `high_c` thresholds on non-Linux targets).
- **Deterministic ordering:** Sort `sysinfo::Networks` results by natural interface name (`en2` < `en10`) — never rely on `HashMap` iteration order.
- **Doctests:** `cargo test --all-targets` skips doctests; run `cargo test --locked --all-features` so `README.md` doctests execute.
- **Measure across hardware vendors:** Vendor-specific fast paths (e.g., AMD `amdgpu.ids`) can mask full scans paid on other GPU vendors.

### Windows
- **PDH init (~185 ms):** `CpuRefreshKind::everything()` sets `frequency` and triggers PDH `get_frequencies()`; request frequency only when `cpu-freq` is selected. `System::load_average()` uses a zero-seeded PDH counter (useless -> skipped).
- **SMBIOS / SetupAPI / IOCTLs:** SMBIOS Speed is at offset `0x15` (`0x13–0x14` is Type Detail). `SP_DEVICE_INTERFACE_DETAIL_DATA_W` `cbSize` is 8 on x64 while `DevicePath` starts at offset 4. Storage IOCTLs use `FILE_ANY_ACCESS` (zero-access handle); battery IOCTLs need `GENERIC_READ`. `StorageDeviceTemperatureProperty` is `52` (not `51`); reject `-274`/`i16::MIN` sentinels.
- **WDDM `D3DKMT`:** `D3DKMT_NODEMETADATA` packs at 78 bytes; `RunningTime` is in 100-ns ticks; never map `Power` % of TDP to watts. Energy meter RAPL deltas scale at `0.036 W/(pWh/100ns-tick)`. `D3DKMTQueryStatistics` process queries reject `PROCESS_QUERY_LIMITED_INFORMATION` (`0x1000`) with `STATUS_INVALID_PARAMETER` (`0xC000000D`) — open target PIDs with `PROCESS_QUERY_INFORMATION` (`0x0400`). `D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT_GROUP` (`9`) returns `[Budget, Requested, Usage, ...]` (`Usage` at index 2); `NVML` reports `NVML_VALUE_NOT_AVAILABLE` (`u64::MAX`) for per-process memory under WDDM so prefer `D3DKMT` per-process stats when non-empty.
- **Networking (`GetIfTable2`):** Filter out `FilterInterface` (NDIS filters duplicate counters), but don't restrict to `HardwareInterface` (drops WireGuard/VPN tunnels). Never use `GetIfTable` (32-bit counters wrap at 4 GB). Note `GAA_FLAG_SKIP_DNS_SERVER` leaves `FirstDnsServerAddress` null.
- **Job Object `own_cpu_time`:** Never mix `GetProcessTimes` and Job Object time via `max()` across snapshots — prefer Job Object whenever present.
- **OpenGL / DLLs / Terminal:** Stock Windows has no headless EGL — WGL needs a hidden window + registered class cleaned up by a Drop guard. Load system DLLs with `LOAD_LIBRARY_SEARCH_SYSTEM32`. Windows Terminal version is in its MSIX package folder name.

### macOS
- **ObjC `objc_msgSend` ABI:** Declare bare symbol and `transmute` to exact non-variadic `extern "C"` signatures — C-variadic (`...`) spills args to stack on `aarch64-apple-darwin` while ObjC expects registers `x2+`.
- **Network & Alignment:** `getifaddrs` `if_data` counters wrap at 4 GiB -> use `sysctl(NET_RT_IFLIST2)` / `if_data64` (4-byte aligned -> copy fields, never borrow `&data.ifi_ibytes`, E0793).
- **Frameworks & CGL:** `dlopen` requires full `/System/Library/Frameworks/X.framework/X` paths. CGL requires core profile attribute to report OpenGL `4.1` instead of legacy `2.1`.
- **IOKit / CoreFoundation fast paths:** Use `IOBlockStorageDriver` instead of `diskutil`; `IODeviceTree:/chosen` instead of `system_profiler`; read `AppleARMBacklight` only when `CGDisplayIsBuiltin` is active, else `IOMobileFramebuffer`.
- **Volumes & Caskroom:** Avoid `kCFURLVolumeAvailableCapacityForImportantUsageKey` (~9 ms/mount); use `statfs` `f_bavail` + CF `IsBrowsable`/`IsLocal` (`/System/Volumes/Data` has `MNT_DONTBROWSE`). Skip dotfiles in `/opt/homebrew/Caskroom`.
- **Apple Silicon Cache Topology:** Top-level `hw.l*cachesize` reports Efficiency cores only -> iterate `hw.perflevel0..hw.nperflevels-1`, handling both 4-byte `CTLTYPE_INT` and 8-byte `CTLTYPE_QUAD` sysctl sizes.
- **Process Enumeration (`libproc` vs `sysinfo`):** Query `proc_listallpids` + `PROC_PIDTBSDINFO` / `PROC_PIDTASKALLINFO` directly via `macos_ffi`, calling `proc_pidpath` only on ancestor PIDs and top N winners.
- **`IOReport` ANE residency fast path:** Walk up from `H11ANEIn` to `RTBuddy(ANE)` and call `IOReportCopyChannelsForDriver` (~0.32 ms unprivileged vs ~43 ms full scan).
- **Darwin `notify_get_state` unposted-key trap (macOS 26+ Bluetooth):** `notify_register_check` + `notify_get_state` returns `NOTIFY_STATUS_OK` with `0` for nonexistent/unposted keys, so `com.apple.bluetooth.power == 0` alone cannot distinguish `Off` from absent. Use `com.apple.bluetooth.state` (`CBManagerState`: `4` = `PoweredOff`, `5` = `PoweredOn`) as a self-authenticating non-zero signal, falling back to `power == 1` only when `state` is `0`/absent.

### Linux
- **`/proc/diskstats`:** Counts 512-byte sectors regardless of `hw_sector_size`.
- **Non-dumpable `/proc/<pid>/stat` ownership:** Non-dumpable Linux processes keep `/proc/<pid>` owned by the process user while `/proc/<pid>/stat` is owned by root (`task_dump_owner`); use `DirEntry::metadata().uid()` for display UID and `fstat(/proc/<pid>/stat)` only to gate `/proc/<pid>/io` `EACCES`.
- **Pseudo-file `read_to_string` ramp:** `std::fs::read_to_string` on `st_size == 0` `/proc` pseudo-files issues a `statx` plus a 32-byte doubling `read()` ramp; use reusable pre-sized byte buffers (`read_pseudo_file_bytes` / `read_single_record_from_open`).
- **`resolvectl` vs `/proc/net/route`:** `Default Route: yes` in `resolvectl` marks DNS routing (can include VPNs); resolve default interface from `/proc/net/route`.
- **HID & Input:** Kernel capability bitmaps print most-significant word first (bits 0–63 are last). Logitech Unifying/Bolt receivers expose identical HID descriptors for keyboards and mice — do not guess via heuristics.
- **`udev` & `pci.ids`:** Read `/run/udev/data/+pci:<slot>` before walking 1.6 MB `pci.ids`. Read `/sys/bus/hdaudio/devices/*` before `/proc/asound/card*/codec#*` (SOF DSP codecs stall ~115 ms).
- **RPM SQLite & `wpaperd`:** `rusqlite` `Connection::open` fails on queries against `0644` rpmdb unless opened with `immutable=1`. For `wpaperd`, prefer `config.toml` (1.0) exclusively when readable over leftover pre-1.0 `wallpaper.toml`.
- **IPv4-first HTTP DNS:** Query `AF_INET` first in `http.rs` to avoid Docker `127.0.0.11` dual-stack UDP conntrack races.

### Cross-Platform
- **UTF-8 URL encoding:** Iterate `s.bytes()`, never `c as u32`.
- **Terminal sanitization:** Plain HTTP weather replies (`wttr.in`) are untrusted input -> reject replies with control bytes while preserving combining marks (`U+FE0F`).
- **GPU APIs:** Vulkan < 1.2 silently ignores `pNext`; `vkEnumerateInstanceVersion` returns loader version, not device `apiVersion`; skip Mesa `llvmpipe` software device.
- **NVML memory v1 vs v2:** On GSP-enabled NVIDIA GPUs, `nvmlDeviceGetMemoryInfo` (v1) folds firmware `reserved` VRAM into `used`, inflating idle VRAM usage; prefer `nvmlDeviceGetMemoryInfo_v2` (`version = sizeof(nvmlMemory_v2_t) | (2 << 24)`) with v1 fallback so `used` matches `nvidia-smi`.
- **Open items:** Confirm `intel_vpu` `npu_memory_utilization` sysfs units on real Intel NPU hardware; Intel Mac internal NVMe label verification.
