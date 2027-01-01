// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live disk I/O throughput, filesystem usage, and network interface telemetry.

use serde::Serialize;

/// Live throughput, IOPS, busy time, and cumulative totals for a physical whole disk.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct DiskIoSnapshot {
    /// Kernel device name (`nvme0n1`, `PhysicalDrive0`, etc.).
    pub device: String,
    /// Read throughput in bytes per second.
    pub read_bytes_per_sec: f64,
    /// Write throughput in bytes per second.
    pub write_bytes_per_sec: f64,
    /// Read operations per second, when reported by the OS.
    pub read_iops: Option<f64>,
    /// Write operations per second, when reported by the OS.
    pub write_iops: Option<f64>,
    /// Percentage of the sampling interval the disk spent doing I/O (`0.0..=100.0`).
    pub busy_pct: Option<f32>,
    /// Cumulative bytes read since boot.
    pub read_total_bytes: u64,
    /// Cumulative bytes written since boot.
    pub write_total_bytes: u64,
}

/// Space usage snapshot for a mounted logical filesystem.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct FilesystemSnapshot {
    /// Mount point path (for example `"/"` or `"C:\\"`).
    pub mount_point: String,
    /// Backing block device name, when known.
    pub device: String,
    /// Filesystem type label (for example `"btrfs"`, `"ext4"`, `"apfs"`).
    pub fs_type: String,
    /// Total filesystem capacity in bytes.
    pub total_bytes: u64,
    /// Used filesystem space in bytes (`total_bytes - available_bytes`).
    pub used_bytes: u64,
    /// Available space for unprivileged callers in bytes.
    pub available_bytes: u64,
    /// Usage percentage (`0.0..=100.0`).
    pub usage_pct: f32,
}

/// Live wireless link metrics for connected Wi-Fi interfaces.
///
/// Populated natively via `nl80211` on Linux, CoreWLAN on macOS, and `wlanapi.dll` on Windows.
/// Every field is omitted from JSON when unavailable on the current OS, driver, or association.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct WifiLinkSnapshot {
    /// Connected network SSID, when accessible to the calling process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// Received signal strength in dBm (e.g. `-48`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_dbm: Option<i32>,
    /// Normalized signal quality percentage (`0..=100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_pct: Option<u8>,
    /// Negotiated receive PHY bitrate in Mbit/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_bitrate_mbps: Option<f32>,
    /// Negotiated transmit PHY bitrate in Mbit/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_bitrate_mbps: Option<f32>,
    /// Center frequency in MHz (for example `5745`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq_mhz: Option<u32>,
    /// IEEE 802.11 channel number (for example `149`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u32>,
    /// Channel bandwidth in MHz (for example `80`, `160`, or `320`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_width_mhz: Option<u16>,
    /// Short 802.11 PHY generation standard (for example `"802.11ax"` or `"802.11be"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phy_standard: Option<String>,
    /// Driver-estimated TCP/IP throughput in Mbit/s (Linux `nl80211`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_throughput_mbps: Option<f32>,
    /// Cumulative transmit retry count (Linux `nl80211`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_retries: Option<u32>,
    /// Cumulative failed transmission count (Linux `nl80211`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_failed: Option<u32>,
    /// Cumulative beacon loss event count (Linux `nl80211`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_loss: Option<u32>,
}

impl From<crate::network::WifiLinkData> for WifiLinkSnapshot {
    fn from(d: crate::network::WifiLinkData) -> Self {
        Self {
            ssid: d.ssid,
            signal_dbm: d.signal_dbm,
            signal_pct: d.signal_pct,
            rx_bitrate_mbps: d.rx_bitrate_mbps,
            tx_bitrate_mbps: d.tx_bitrate_mbps,
            freq_mhz: d.freq_mhz,
            channel: d.channel,
            channel_width_mhz: d.channel_width_mhz,
            phy_standard: d.phy_standard,
            expected_throughput_mbps: d.expected_throughput_mbps,
            tx_retries: d.tx_retries,
            tx_failed: d.tx_failed,
            beacon_loss: d.beacon_loss,
        }
    }
}

/// Live throughput, packet rates, errors, and link state for a network interface.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct NetIoSnapshot {
    /// Interface name (`wlp0s20f3`, `en0`, `Wi-Fi`, etc.).
    pub interface: String,
    /// `true` when this is the detected default-route interface.
    pub is_active: bool,
    /// `true` when the interface operational state is up.
    pub is_up: bool,
    /// Receive rate in bytes per second.
    pub rx_bytes_per_sec: f64,
    /// Transmit rate in bytes per second.
    pub tx_bytes_per_sec: f64,
    /// Receive packet rate in packets per second, when reported by the OS.
    pub rx_packets_per_sec: Option<f64>,
    /// Transmit packet rate in packets per second, when reported by the OS.
    pub tx_packets_per_sec: Option<f64>,
    /// Cumulative bytes received since boot or interface creation.
    pub rx_total_bytes: u64,
    /// Cumulative bytes transmitted since boot or interface creation.
    pub tx_total_bytes: u64,
    /// Cumulative receive error count, when reported by the OS.
    pub rx_errors: Option<u64>,
    /// Cumulative transmit error count, when reported by the OS.
    pub tx_errors: Option<u64>,
    /// Negotiated link speed in Mbit/s, when known and positive.
    pub link_speed_mbps: Option<u64>,
    /// Live Wi-Fi association metrics when this interface is a connected wireless link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<WifiLinkSnapshot>,
}

/// Raw cumulative disk counters captured at a single instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiskRaw {
    pub device: String,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub reads_completed: Option<u64>,
    pub writes_completed: Option<u64>,
    pub io_ticks_ms: Option<u64>,
}

/// Raw cumulative network interface counters captured at a single instant.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct NetRaw {
    pub interface: String,
    pub is_up: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: Option<u64>,
    pub tx_packets: Option<u64>,
    pub rx_errors: Option<u64>,
    pub tx_errors: Option<u64>,
    pub link_speed_mbps: Option<u64>,
    pub wifi: Option<WifiLinkSnapshot>,
}

/// Parses Linux `/proc/diskstats` including IOPS and `io_ticks` busy time.
///
/// Linux always reports `/proc/diskstats` sector columns in fixed 512-byte sectors regardless
/// of the underlying device's `hw_sector_size`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_diskstats_extended(content: &str, keep: impl Fn(&str) -> bool) -> Vec<DiskRaw> {
    const SECTOR_BYTES: u64 = 512;
    const COL_NAME: usize = 2;
    const COL_READS_COMPLETED: usize = 3;
    const COL_SECTORS_READ: usize = 5;
    const COL_WRITES_COMPLETED: usize = 7;
    const COL_SECTORS_WRITTEN: usize = 9;
    const COL_IO_TICKS_MS: usize = 12;

    let mut out = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() <= COL_SECTORS_WRITTEN {
            continue;
        }
        let name = fields[COL_NAME];
        if !keep(name) {
            continue;
        }
        let (Ok(read_sectors), Ok(write_sectors)) = (
            fields[COL_SECTORS_READ].parse::<u64>(),
            fields[COL_SECTORS_WRITTEN].parse::<u64>(),
        ) else {
            continue;
        };
        let reads_completed = fields[COL_READS_COMPLETED].parse::<u64>().ok();
        let writes_completed = fields[COL_WRITES_COMPLETED].parse::<u64>().ok();
        let io_ticks_ms = fields
            .get(COL_IO_TICKS_MS)
            .and_then(|s| s.parse::<u64>().ok());

        out.push(DiskRaw {
            device: name.to_string(),
            read_bytes: read_sectors.saturating_mul(SECTOR_BYTES),
            write_bytes: write_sectors.saturating_mul(SECTOR_BYTES),
            reads_completed,
            writes_completed,
            io_ticks_ms,
        });
    }
    out.sort_by(|a, b| a.device.cmp(&b.device));
    out
}

/// Parses Linux `/sys/class/net/<iface>/speed`, rejecting unknown `-1` or `0` values.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_link_speed_mbps(raw: &str) -> Option<u64> {
    let val = raw.trim().parse::<i64>().ok()?;
    (val > 0).then_some(val as u64)
}

/// Determines whether a Linux network interface is operationally up from sysfs
/// `operstate` and `carrier`. L3 tunnels (WireGuard, tun) and loopback report
/// `operstate = "unknown"` with `carrier = "1"` while active.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_iface_is_up(operstate: Option<&str>, carrier: Option<&str>) -> bool {
    match operstate.map(str::trim) {
        Some("up") => true,
        Some("unknown") => carrier.map(str::trim) == Some("1"),
        _ => false,
    }
}

/// Computes per-disk rates, IOPS, and busy percentage between two samples.
pub(crate) fn compute_disk_io_snapshots(
    prev: Option<&[DiskRaw]>,
    curr: &[DiskRaw],
    elapsed_secs: f64,
) -> Vec<DiskIoSnapshot> {
    let valid_window = prev.is_some() && elapsed_secs.is_finite() && elapsed_secs > 0.0;
    curr.iter()
        .map(|now| {
            let p = if valid_window {
                prev.and_then(|list| list.iter().find(|d| d.device == now.device))
            } else {
                None
            };
            let (read_bps, write_bps, read_iops, write_iops, busy_pct) = if let Some(prev) = p {
                let r_bps = now.read_bytes.saturating_sub(prev.read_bytes) as f64 / elapsed_secs;
                let w_bps = now.write_bytes.saturating_sub(prev.write_bytes) as f64 / elapsed_secs;
                let r_iops = match (prev.reads_completed, now.reads_completed) {
                    (Some(a), Some(b)) => Some(b.saturating_sub(a) as f64 / elapsed_secs),
                    _ => None,
                };
                let w_iops = match (prev.writes_completed, now.writes_completed) {
                    (Some(a), Some(b)) => Some(b.saturating_sub(a) as f64 / elapsed_secs),
                    _ => None,
                };
                let busy = match (prev.io_ticks_ms, now.io_ticks_ms) {
                    (Some(a), Some(b)) => {
                        let delta_ms = b.saturating_sub(a) as f64;
                        Some(
                            ((delta_ms / (elapsed_secs * 1000.0)) * 100.0).clamp(0.0, 100.0) as f32,
                        )
                    }
                    _ => None,
                };
                (r_bps, w_bps, r_iops, w_iops, busy)
            } else {
                (0.0, 0.0, None, None, None)
            };

            DiskIoSnapshot {
                device: now.device.clone(),
                read_bytes_per_sec: read_bps,
                write_bytes_per_sec: write_bps,
                read_iops,
                write_iops,
                busy_pct,
                read_total_bytes: now.read_bytes,
                write_total_bytes: now.write_bytes,
            }
        })
        .collect()
}

/// Computes per-interface network rates and packet rates between two samples.
pub(crate) fn compute_net_io_snapshots(
    prev: Option<&[NetRaw]>,
    curr: &[NetRaw],
    active_iface: Option<&str>,
    elapsed_secs: f64,
) -> Vec<NetIoSnapshot> {
    let valid_window = prev.is_some() && elapsed_secs.is_finite() && elapsed_secs > 0.0;
    curr.iter()
        .map(|now| {
            let p = if valid_window {
                prev.and_then(|list| list.iter().find(|n| n.interface == now.interface))
            } else {
                None
            };
            let (rx_bps, tx_bps, rx_pps, tx_pps) = if let Some(prev) = p {
                let rx_b = now.rx_bytes.saturating_sub(prev.rx_bytes) as f64 / elapsed_secs;
                let tx_b = now.tx_bytes.saturating_sub(prev.tx_bytes) as f64 / elapsed_secs;
                let rx_p = match (prev.rx_packets, now.rx_packets) {
                    (Some(a), Some(b)) => Some(b.saturating_sub(a) as f64 / elapsed_secs),
                    _ => None,
                };
                let tx_p = match (prev.tx_packets, now.tx_packets) {
                    (Some(a), Some(b)) => Some(b.saturating_sub(a) as f64 / elapsed_secs),
                    _ => None,
                };
                (rx_b, tx_b, rx_p, tx_p)
            } else {
                (0.0, 0.0, None, None)
            };

            NetIoSnapshot {
                interface: now.interface.clone(),
                is_active: active_iface.is_some_and(|a| a == now.interface),
                is_up: now.is_up,
                rx_bytes_per_sec: rx_bps,
                tx_bytes_per_sec: tx_bps,
                rx_packets_per_sec: rx_pps,
                tx_packets_per_sec: tx_pps,
                rx_total_bytes: now.rx_bytes,
                tx_total_bytes: now.tx_bytes,
                rx_errors: now.rx_errors,
                tx_errors: now.tx_errors,
                link_speed_mbps: now.link_speed_mbps,
                wifi: now.wifi.clone(),
            }
        })
        .collect()
}

/// Stateful I/O collector holding independent disk and network baselines.
pub(crate) struct IoCollector {
    include_fuse: bool,
    include_loopback: bool,
    prev_disk: Option<(Vec<DiskRaw>, std::time::Instant)>,
    prev_net: Option<(Vec<NetRaw>, std::time::Instant)>,
    #[cfg(target_os = "linux")]
    scratch_buf: Vec<u8>,
    #[cfg(target_os = "linux")]
    nl80211: Option<crate::nl80211::Nl80211Client>,
    #[cfg(target_os = "linux")]
    nl80211_init_attempted: bool,
    #[cfg(not(target_os = "linux"))]
    disks: Option<sysinfo::Disks>,
    #[cfg(target_os = "macos")]
    active_iface_cache: Option<(Option<String>, std::time::Instant)>,
}

impl IoCollector {
    pub(crate) fn new(include_fuse: bool, include_loopback: bool) -> Self {
        Self {
            include_fuse,
            include_loopback,
            prev_disk: None,
            prev_net: None,
            #[cfg(target_os = "linux")]
            scratch_buf: Vec::with_capacity(8192),
            #[cfg(target_os = "linux")]
            nl80211: None,
            #[cfg(target_os = "linux")]
            nl80211_init_attempted: false,
            #[cfg(not(target_os = "linux"))]
            disks: sysinfo::Disks::new_with_refreshed_list_specifics(
                sysinfo::DiskRefreshKind::nothing().with_storage(),
            )
            .ok(),
            #[cfg(target_os = "macos")]
            active_iface_cache: None,
        }
    }

    pub(crate) fn sample_disk_io(&mut self) -> Vec<DiskIoSnapshot> {
        let now = std::time::Instant::now();
        #[cfg(target_os = "linux")]
        let curr = sample_disk_raw(&mut self.scratch_buf);
        #[cfg(not(target_os = "linux"))]
        let curr = sample_disk_raw();
        let snaps = match self.prev_disk {
            Some((ref prev, prev_at)) => {
                let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
                compute_disk_io_snapshots(Some(prev), &curr, elapsed)
            }
            None => compute_disk_io_snapshots(None, &curr, 0.0),
        };
        self.prev_disk = Some((curr, now));
        snaps
    }

    pub(crate) fn sample_net_io(&mut self) -> Vec<NetIoSnapshot> {
        let now = std::time::Instant::now();
        #[cfg(target_os = "linux")]
        let curr = sample_net_raw(
            self.include_loopback,
            &mut self.nl80211,
            &mut self.nl80211_init_attempted,
        );
        #[cfg(not(target_os = "linux"))]
        let curr = sample_net_raw(self.include_loopback);
        let active_iface = self.active_interface(now);
        let snaps = match self.prev_net {
            Some((ref prev, prev_at)) => {
                let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
                compute_net_io_snapshots(Some(prev), &curr, active_iface.as_deref(), elapsed)
            }
            None => compute_net_io_snapshots(None, &curr, active_iface.as_deref(), 0.0),
        };
        self.prev_net = Some((curr, now));
        snaps
    }

    pub(crate) fn sample_filesystems(&mut self) -> Vec<FilesystemSnapshot> {
        let logical = crate::disk::detect_logical_disks(self.include_fuse);
        #[cfg(target_os = "linux")]
        let mount_devices = read_linux_mount_devices(&mut self.scratch_buf);
        #[cfg(not(target_os = "linux"))]
        let mount_devices = {
            let mut map = std::collections::HashMap::new();
            if let Some(ref mut disks) = self.disks {
                disks.refresh(true);
                for disk in disks.iter() {
                    map.insert(
                        disk.mount_point().to_string_lossy().into_owned(),
                        disk.name().to_string_lossy().into_owned(),
                    );
                }
            }
            map
        };

        let mut out: Vec<FilesystemSnapshot> = logical
            .into_iter()
            .map(|(mount_point, total_bytes, available_bytes, fs_type)| {
                let used_bytes = total_bytes.saturating_sub(available_bytes);
                let usage_pct = if total_bytes > 0 {
                    ((used_bytes as f64 / total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                };
                let device = mount_devices.get(&mount_point).cloned().unwrap_or_default();
                FilesystemSnapshot {
                    mount_point,
                    device,
                    fs_type,
                    total_bytes,
                    used_bytes,
                    available_bytes,
                    usage_pct,
                }
            })
            .collect();
        out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        out
    }

    fn active_interface(&mut self, _now: std::time::Instant) -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            crate::live::read_pseudo_file_bytes("/proc/net/route", &mut self.scratch_buf, 4096)
                .ok()?;
            let content = String::from_utf8_lossy(&self.scratch_buf);
            crate::network::parse_proc_net_route(&content)
        }
        #[cfg(target_os = "macos")]
        {
            // Cache the default-route interface briefly so 1 Hz ticks never spawn `route`.
            const REFRESH_AFTER: std::time::Duration = std::time::Duration::from_secs(10);
            if let Some((ref cached, at)) = self.active_iface_cache {
                if _now.saturating_duration_since(at) < REFRESH_AFTER {
                    return cached.clone();
                }
            }
            let fresh = crate::network::detect_active_interface_and_local_ip().1;
            self.active_iface_cache = Some((fresh.clone(), _now));
            fresh
        }
        #[cfg(target_os = "windows")]
        {
            crate::network::detect_active_interface_and_local_ip().1
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn sample_disk_raw(scratch_buf: &mut Vec<u8>) -> Vec<DiskRaw> {
    if crate::live::read_pseudo_file_bytes("/proc/diskstats", scratch_buf, 8192).is_err() {
        return Vec::new();
    }
    let content = String::from_utf8_lossy(scratch_buf);
    parse_diskstats_extended(&content, crate::io::is_physical_disk)
}

#[cfg(not(target_os = "linux"))]
fn sample_disk_raw() -> Vec<DiskRaw> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::get_block_storage_io_detailed()
            .into_iter()
            .map(|c| DiskRaw {
                device: c.device,
                read_bytes: c.read_bytes,
                write_bytes: c.write_bytes,
                reads_completed: c.reads_completed,
                writes_completed: c.writes_completed,
                io_ticks_ms: c.total_time_ns.map(|ns| ns / 1_000_000),
            })
            .collect()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let mut out: Vec<DiskRaw> = crate::io::sample_disk_io()
            .into_iter()
            .map(|c| DiskRaw {
                device: c.device,
                read_bytes: c.read,
                write_bytes: c.write,
                reads_completed: None,
                writes_completed: None,
                io_ticks_ms: None,
            })
            .collect();
        out.sort_by(|a, b| a.device.cmp(&b.device));
        out
    }
}

#[cfg(target_os = "linux")]
fn sample_net_raw(
    include_loopback: bool,
    nl80211: &mut Option<crate::nl80211::Nl80211Client>,
    nl80211_init_attempted: &mut bool,
) -> Vec<NetRaw> {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let read_u64 =
        |p: std::path::PathBuf| std::fs::read_to_string(p).ok()?.trim().parse::<u64>().ok();
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !include_loopback && (name == "lo" || name.starts_with("lo:")) {
            continue;
        }
        let path = entry.path();
        let stats = path.join("statistics");
        let (Some(rx_bytes), Some(tx_bytes)) = (
            read_u64(stats.join("rx_bytes")),
            read_u64(stats.join("tx_bytes")),
        ) else {
            continue;
        };
        let operstate = std::fs::read_to_string(path.join("operstate")).ok();
        let carrier = (operstate.as_deref().map(str::trim) == Some("unknown"))
            .then(|| std::fs::read_to_string(path.join("carrier")).ok())
            .flatten();
        let is_up = parse_linux_iface_is_up(operstate.as_deref(), carrier.as_deref());
        let mut link_speed_mbps = std::fs::read_to_string(path.join("speed"))
            .ok()
            .and_then(|s| parse_link_speed_mbps(&s));
        let is_wireless = path.join("wireless").exists() || path.join("phy80211").exists();
        let wifi = if is_up && is_wireless {
            if !*nl80211_init_attempted {
                *nl80211_init_attempted = true;
                *nl80211 = crate::nl80211::Nl80211Client::open();
            }
            let ifindex = read_u64(path.join("ifindex"))
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v > 0);
            match (nl80211.as_mut(), ifindex) {
                (Some(client), Some(idx)) => {
                    client.query_interface(idx).map(WifiLinkSnapshot::from)
                }
                _ => None,
            }
        } else {
            None
        };
        if link_speed_mbps.is_none() {
            link_speed_mbps = wifi.as_ref().and_then(|w| {
                crate::network::derive_wifi_link_speed_mbps(w.rx_bitrate_mbps, w.tx_bitrate_mbps)
            });
        }
        out.push(NetRaw {
            interface: name,
            is_up,
            rx_bytes,
            tx_bytes,
            rx_packets: read_u64(stats.join("rx_packets")),
            tx_packets: read_u64(stats.join("tx_packets")),
            rx_errors: read_u64(stats.join("rx_errors")),
            tx_errors: read_u64(stats.join("tx_errors")),
            link_speed_mbps,
            wifi,
        });
    }
    out.sort_by(|a, b| a.interface.cmp(&b.interface));
    out
}

#[cfg(not(target_os = "linux"))]
fn sample_net_raw(include_loopback: bool) -> Vec<NetRaw> {
    let mut out: Vec<NetRaw> = crate::io::sample_net_stats_with_loopback(include_loopback)
        .into_iter()
        .map(|c| NetRaw {
            interface: c.interface,
            is_up: c.is_up,
            rx_bytes: c.rx_bytes,
            tx_bytes: c.tx_bytes,
            rx_packets: c.rx_packets,
            tx_packets: c.tx_packets,
            rx_errors: c.rx_errors,
            tx_errors: c.tx_errors,
            link_speed_mbps: c.link_speed_mbps,
            wifi: c.wifi.map(WifiLinkSnapshot::from),
        })
        .collect();
    out.sort_by(|a, b| a.interface.cmp(&b.interface));
    out
}

#[cfg(target_os = "linux")]
fn read_linux_mount_devices(
    scratch_buf: &mut Vec<u8>,
) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    if crate::live::read_pseudo_file_bytes("/proc/mounts", scratch_buf, 8192).is_err() {
        return map;
    }
    let mounts = String::from_utf8_lossy(scratch_buf);
    for line in mounts.lines() {
        let mut parts = line.splitn(4, ' ');
        if let (Some(dev), Some(mp)) = (parts.next(), parts.next()) {
            map.entry(mp.to_string()).or_insert_with(|| dev.to_string());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISKSTATS: &str = "\
 259       0 nvme0n1 100 0 2048 50 40 0 1024 30 0 250 80 0 0 0 0 0 0
 259       1 nvme0n1p1 10 0 64 5 2 0 16 1 0 10 6 0 0 0 0 0 0
";

    #[test]
    fn parse_diskstats_extended_extracts_bytes_iops_and_io_ticks() {
        let parsed = parse_diskstats_extended(DISKSTATS, |n| n == "nvme0n1");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].device, "nvme0n1");
        assert_eq!(parsed[0].read_bytes, 2048 * 512);
        assert_eq!(parsed[0].write_bytes, 1024 * 512);
        assert_eq!(parsed[0].reads_completed, Some(100));
        assert_eq!(parsed[0].writes_completed, Some(40));
        assert_eq!(parsed[0].io_ticks_ms, Some(250));
    }

    #[test]
    fn compute_disk_io_handles_first_tick_delta_reset_and_new_device() {
        let prev = vec![DiskRaw {
            device: "nvme0n1".to_string(),
            read_bytes: 1_000,
            write_bytes: 2_000,
            reads_completed: Some(10),
            writes_completed: Some(20),
            io_ticks_ms: Some(100),
        }];
        let curr = vec![
            DiskRaw {
                device: "nvme0n1".to_string(),
                read_bytes: 3_000,
                write_bytes: 1_000, // reset -> clamped to 0
                reads_completed: Some(20),
                writes_completed: Some(25),
                io_ticks_ms: Some(600), // +500 ms over 1.0s => 50%
            },
            DiskRaw {
                device: "sda".to_string(), // appeared mid-run -> 0 rate
                read_bytes: 99_999,
                write_bytes: 88_888,
                reads_completed: Some(50),
                writes_completed: Some(50),
                io_ticks_ms: Some(500),
            },
        ];

        // First tick (no baseline): zero rates, no busy_pct.
        let first = compute_disk_io_snapshots(None, &curr, 0.0);
        assert_eq!(first[0].read_bytes_per_sec, 0.0);
        assert_eq!(first[0].busy_pct, None);

        let next = compute_disk_io_snapshots(Some(&prev), &curr, 1.0);
        assert_eq!(next[0].read_bytes_per_sec, 2_000.0);
        assert_eq!(next[0].write_bytes_per_sec, 0.0);
        assert_eq!(next[0].read_iops, Some(10.0));
        assert_eq!(next[0].write_iops, Some(5.0));
        assert_eq!(next[0].busy_pct, Some(50.0));
        assert_eq!(next[1].read_bytes_per_sec, 0.0);
        assert_eq!(next[1].busy_pct, None);
    }

    #[test]
    fn compute_net_io_marks_active_and_computes_rates() {
        let prev = vec![NetRaw {
            interface: "en0".to_string(),
            is_up: true,
            rx_bytes: 500,
            tx_bytes: 1_000,
            rx_packets: Some(5),
            tx_packets: Some(10),
            rx_errors: Some(0),
            tx_errors: Some(1),
            link_speed_mbps: Some(1000),
            wifi: None,
        }];
        let curr = vec![NetRaw {
            interface: "en0".to_string(),
            is_up: true,
            rx_bytes: 1_500,
            tx_bytes: 1_500,
            rx_packets: Some(15),
            tx_packets: Some(15),
            rx_errors: Some(0),
            tx_errors: Some(2),
            link_speed_mbps: Some(1000),
            wifi: Some(WifiLinkSnapshot {
                ssid: Some("TestWiFi".to_string()),
                signal_dbm: Some(-48),
                signal_pct: Some(100),
                rx_bitrate_mbps: Some(2161.3),
                tx_bitrate_mbps: Some(1921.5),
                ..Default::default()
            }),
        }];
        let snaps = compute_net_io_snapshots(Some(&prev), &curr, Some("en0"), 0.5);
        assert_eq!(snaps.len(), 1);
        assert!(snaps[0].is_active);
        assert_eq!(snaps[0].rx_bytes_per_sec, 2_000.0);
        assert_eq!(snaps[0].tx_bytes_per_sec, 1_000.0);
        assert_eq!(snaps[0].rx_packets_per_sec, Some(20.0));
        assert_eq!(snaps[0].tx_errors, Some(2));
        assert_eq!(snaps[0].wifi.as_ref().and_then(|w| w.signal_dbm), Some(-48));
    }

    #[test]
    fn net_io_and_wifi_snapshot_omit_absent_optional_keys() {
        let wired = NetIoSnapshot {
            interface: "eth0".to_string(),
            is_up: true,
            ..Default::default()
        };
        let wired_keys = crate::live::tests::serialized_struct_keys(&wired);
        assert!(!wired_keys.contains(&"wifi"));

        let wifi = WifiLinkSnapshot {
            signal_dbm: Some(-52),
            signal_pct: Some(96),
            ..Default::default()
        };
        let wifi_keys = crate::live::tests::serialized_struct_keys(&wifi);
        assert_eq!(wifi_keys, vec!["signal_dbm", "signal_pct"]);
    }

    #[test]
    fn parse_link_speed_mbps_rejects_negative_and_zero() {
        assert_eq!(parse_link_speed_mbps("2500\n"), Some(2500));
        assert_eq!(parse_link_speed_mbps("-1\n"), None);
        assert_eq!(parse_link_speed_mbps("0\n"), None);
        assert_eq!(parse_link_speed_mbps("unknown"), None);
    }

    #[test]
    fn parse_linux_iface_is_up_handles_tunnels_and_down_links() {
        assert!(parse_linux_iface_is_up(Some("up\n"), None));
        assert!(parse_linux_iface_is_up(Some("unknown\n"), Some("1\n")));
        assert!(!parse_linux_iface_is_up(Some("unknown\n"), Some("0\n")));
        assert!(!parse_linux_iface_is_up(Some("unknown"), None));
        assert!(!parse_linux_iface_is_up(Some("down"), Some("1")));
        assert!(!parse_linux_iface_is_up(None, Some("1")));
    }
}
