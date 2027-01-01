// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/l1a/retch/main/assets/logos/retch.svg",
    html_favicon_url = "https://raw.githubusercontent.com/l1a/retch/main/assets/logos/retch.png"
)]
#![warn(missing_docs)]
#![doc = include_str!("../README.md")]

#[doc(hidden)]
pub mod audio;
pub mod battery;
pub(crate) mod bios;
pub(crate) mod bluetooth;
pub(crate) mod btrfs;
#[doc(hidden)]
pub mod camera;
pub(crate) mod codec;
pub(crate) mod disk;
#[doc(hidden)]
pub mod display;
pub mod fetch;
#[doc(hidden)]
pub mod gamepad;
pub mod gpu;
pub mod gpu_api;
pub(crate) mod gpu_usage;
pub(crate) mod http;
pub(crate) mod input;
pub(crate) mod io;
#[cfg(feature = "live")]
pub mod live;
pub mod media;
pub(crate) mod memory;
pub(crate) mod motherboard;
pub mod network;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod nl80211;
pub(crate) mod npu;
pub(crate) mod npu_usage;
pub(crate) mod packages;
pub(crate) mod power;
pub(crate) mod proc_tree;
pub(crate) mod security;
pub(crate) mod shell;
pub(crate) mod terminal;
pub(crate) mod theme;
pub(crate) mod timing;
pub(crate) mod virtualization;
pub mod weather;
pub(crate) mod wm;
pub(crate) mod zfs;

// Gated on `test` as well as `windows` so the pure interface-classification rule (which
// decides whether a `GetIfTable2` row is a real adapter or an NDIS filter instance) is
// exercised by the Linux and macOS CI legs too — it is the load-bearing half, and it needs
// no Windows API to test.
#[cfg(any(target_os = "windows", test))]
pub(crate) mod win_d3dkmt;
#[cfg(any(target_os = "windows", test))]
pub(crate) mod win_iftable;
#[cfg(target_os = "windows")]
pub(crate) mod win_reg;
#[cfg(any(target_os = "windows", test))]
pub(crate) mod win_sensors;
#[cfg(target_os = "windows")]
pub(crate) mod win_setupapi;
#[cfg(target_os = "windows")]
pub(crate) mod win_users;
#[cfg(any(target_os = "windows", test))]
pub(crate) mod win_wlan;

#[cfg(target_os = "macos")]
pub(crate) mod macos_ffi;

pub use battery::{get_battery_info, BatteryInfo, BatteryState};
pub use fetch::{CollectOptions, CollectState, SystemInfo, TempUnit};
pub use gpu::{detect_gpus, GpuInfo};
pub use gpu_api::{detect_gpu_apis, GpuApis};
#[cfg(feature = "live")]
pub use live::{
    inspect_process, inspect_process_env, send_process_signal, BatteryLiveSnapshot, CoreKind,
    CoreSnapshot, CpuSnapshot, CpuTopology, CpuUsage, DiskIoSnapshot, FanReading,
    FilesystemSnapshot, GpuEngineKind, GpuEngineSnapshot, GpuLiveSnapshot, GpuProcessKind,
    GpuProcessSnapshot, LiveCollector, LiveMask, LiveOptions, LiveSnapshot, MemorySnapshot,
    NetIoSnapshot, NpuLiveSnapshot, PowerReading, PressureSnapshot, ProcessDetail, ProcessEnvVar,
    ProcessSignal, ProcessSnapshot, ProcessSocket, ProcessState, ProcessUnixSocket, PsiAverages,
    PsiResource, SensorCategory, SensorsSnapshot, SignalError, SocketProtocol, SocketState,
    StaticHardware, TempReading, WifiLinkSnapshot, ZramSnapshot,
};
pub use media::{detect_media, detect_media_info, MediaInfo};
pub use network::NetworkInterface;
pub use weather::WeatherUnit;
