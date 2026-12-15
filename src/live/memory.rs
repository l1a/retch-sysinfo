// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live RAM, swap, and Linux ZRAM compression telemetry.

use serde::Serialize;

/// Live memory usage and compression ratio for a single Linux ZRAM device.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ZramSnapshot {
    /// Block device name (for example `"zram0"`).
    pub device: String,
    /// Uncompressed data size stored in ZRAM, in bytes.
    pub orig_data_bytes: u64,
    /// Compressed data size in memory, in bytes.
    pub compr_data_bytes: u64,
    /// Total memory allocated for compressed data and allocator metadata, in bytes.
    pub mem_used_total_bytes: u64,
    /// Compression ratio (`orig_data_bytes / compr_data_bytes`, or `0.0` if empty).
    pub compression_ratio: f64,
}

/// Live system RAM, page-cache breakdown, swap, and ZRAM metrics.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct MemorySnapshot {
    /// Total usable physical RAM in bytes.
    pub total_bytes: u64,
    /// Used physical RAM in bytes (`total_bytes - available_bytes`).
    pub used_bytes: u64,
    /// Memory estimated available for starting new applications without swapping, in bytes.
    pub available_bytes: u64,
    /// Completely unused physical RAM in bytes.
    pub free_bytes: u64,
    /// Page cache memory in bytes.
    pub cached_bytes: u64,
    /// Kernel buffer cache memory in bytes.
    pub buffers_bytes: u64,
    /// Reclaimable kernel slab memory in bytes.
    pub slab_reclaimable_bytes: u64,
    /// Recently used memory (`Active`), when reported by the OS.
    pub active_bytes: Option<u64>,
    /// Less recently used memory (`Inactive`), when reported by the OS.
    pub inactive_bytes: Option<u64>,
    /// Shared memory (`Shmem`), when reported by the OS.
    pub shared_bytes: Option<u64>,
    /// Total configured swap space in bytes.
    pub swap_total_bytes: u64,
    /// Used swap space in bytes.
    pub swap_used_bytes: u64,
    /// Active Linux ZRAM devices sorted by device name.
    pub zram: Vec<ZramSnapshot>,
}

/// Parses Linux `/proc/meminfo` KiB counters into a byte-granular [`MemorySnapshot`].
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_meminfo(content: &str) -> MemorySnapshot {
    let mut total_kib = 0u64;
    let mut free_kib = 0u64;
    let mut avail_kib: Option<u64> = None;
    let mut buffers_kib = 0u64;
    let mut cached_kib = 0u64;
    let mut sreclaimable_kib = 0u64;
    let mut active_kib: Option<u64> = None;
    let mut inactive_kib: Option<u64> = None;
    let mut shmem_kib: Option<u64> = None;
    let mut swap_total_kib = 0u64;
    let mut swap_free_kib = 0u64;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val) = rest
            .split_ascii_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kib = val,
            "MemFree" => free_kib = val,
            "MemAvailable" => avail_kib = Some(val),
            "Buffers" => buffers_kib = val,
            "Cached" => cached_kib = val,
            "SReclaimable" => sreclaimable_kib = val,
            "Active" => active_kib = Some(val),
            "Inactive" => inactive_kib = Some(val),
            "Shmem" => shmem_kib = Some(val),
            "SwapTotal" => swap_total_kib = val,
            "SwapFree" => swap_free_kib = val,
            _ => {}
        }
    }

    let to_bytes = |kib: u64| kib.saturating_mul(1024);
    let total_bytes = to_bytes(total_kib);
    let free_bytes = to_bytes(free_kib);
    let buffers_bytes = to_bytes(buffers_kib);
    let cached_bytes = to_bytes(cached_kib);
    let slab_reclaimable_bytes = to_bytes(sreclaimable_kib);
    let available_bytes = avail_kib
        .map(to_bytes)
        .unwrap_or_else(|| {
            free_bytes
                .saturating_add(buffers_bytes)
                .saturating_add(cached_bytes)
                .saturating_add(slab_reclaimable_bytes)
        })
        .min(total_bytes);
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let swap_total_bytes = to_bytes(swap_total_kib);
    let swap_used_bytes = swap_total_bytes.saturating_sub(to_bytes(swap_free_kib));

    MemorySnapshot {
        total_bytes,
        used_bytes,
        available_bytes,
        free_bytes,
        cached_bytes,
        buffers_bytes,
        slab_reclaimable_bytes,
        active_bytes: active_kib.map(to_bytes),
        inactive_bytes: inactive_kib.map(to_bytes),
        shared_bytes: shmem_kib.map(to_bytes),
        swap_total_bytes,
        swap_used_bytes,
        zram: Vec::new(),
    }
}

/// Parses Linux `/sys/block/zram*/mm_stat` fields into a [`ZramSnapshot`].
///
/// Unused devices (`orig_data_size == 0`) and malformed lines return `None`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_zram_mm_stat(device: &str, content: &str) -> Option<ZramSnapshot> {
    let mut fields = content.split_ascii_whitespace();
    let orig_data_bytes: u64 = fields.next()?.parse().ok()?;
    let compr_data_bytes: u64 = fields.next()?.parse().ok()?;
    let mem_used_total_bytes: u64 = fields.next()?.parse().ok()?;
    if orig_data_bytes == 0 {
        return None;
    }
    let compression_ratio = if compr_data_bytes > 0 {
        orig_data_bytes as f64 / compr_data_bytes as f64
    } else {
        0.0
    };
    Some(ZramSnapshot {
        device: device.to_string(),
        orig_data_bytes,
        compr_data_bytes,
        mem_used_total_bytes,
        compression_ratio,
    })
}

#[cfg(target_os = "linux")]
fn read_linux_zram() -> Vec<ZramSnapshot> {
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("zram") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(entry.path().join("mm_stat")) else {
            continue;
        };
        if let Some(snap) = parse_zram_mm_stat(&name, &content) {
            out.push(snap);
        }
    }
    out.sort_by(|a, b| a.device.cmp(&b.device));
    out
}

/// Converts macOS `vm_statistics64` page counts into `(active_bytes, inactive_bytes, cached_bytes)`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn compute_macos_vm_breakdown(
    page_size: u64,
    active_pages: u64,
    inactive_pages: u64,
    external_pages: u64,
) -> (Option<u64>, Option<u64>, u64) {
    if page_size == 0 {
        return (None, None, 0);
    }
    (
        Some(active_pages.saturating_mul(page_size)),
        Some(inactive_pages.saturating_mul(page_size)),
        external_pages.saturating_mul(page_size),
    )
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn read_macos_vm_breakdown() -> (Option<u64>, Option<u64>, u64) {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no memory-safety preconditions.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return (None, None, 0);
    }
    extern "C" {
        fn mach_port_deallocate(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
        ) -> libc::kern_return_t;
    }
    // SAFETY: `mach_host_self()` returns a send right that is deallocated below.
    let host = unsafe { libc::mach_host_self() };
    if host == 0 {
        return (None, None, 0);
    }
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `vm_statistics64` is plain integer data valid when zero-initialized.
    let mut stat: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    // SAFETY: `host` is a valid host port; `stat` holds `count` `integer_t` elements.
    let kr = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            &mut stat as *mut libc::vm_statistics64 as libc::host_info64_t,
            &mut count,
        )
    };
    // SAFETY: releases the send right returned by `mach_host_self()`.
    unsafe {
        mach_port_deallocate(libc::mach_task_self(), host);
    }
    if kr != libc::KERN_SUCCESS {
        return (None, None, 0);
    }
    // Copy fields out by value because `libc::vm_statistics64` is `#[repr(packed(8))]`.
    let active = u64::from(stat.active_count);
    let inactive = u64::from(stat.inactive_count);
    let external = u64::from(stat.external_page_count);
    compute_macos_vm_breakdown(page_size as u64, active, inactive, external)
}

/// Stateful memory collector reusing `sysinfo::System` on non-Linux hosts and a scratch buffer on Linux.
pub(crate) struct MemoryCollector {
    #[cfg(target_os = "linux")]
    buf: String,
    #[cfg(not(target_os = "linux"))]
    sys: Option<sysinfo::System>,
}

impl MemoryCollector {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            buf: String::with_capacity(2048),
            #[cfg(not(target_os = "linux"))]
            sys: sysinfo::System::new_with_specifics(
                sysinfo::RefreshKind::nothing()
                    .with_memory(sysinfo::MemoryRefreshKind::everything()),
            )
            .ok(),
        }
    }

    pub(crate) fn sample(&mut self) -> MemorySnapshot {
        #[cfg(target_os = "linux")]
        {
            use std::io::Read;
            self.buf.clear();
            if let Ok(mut file) = std::fs::File::open("/proc/meminfo") {
                let _ = file.read_to_string(&mut self.buf);
            }
            let mut snap = parse_proc_meminfo(&self.buf);
            snap.zram = read_linux_zram();
            snap
        }

        #[cfg(not(target_os = "linux"))]
        {
            let Some(ref mut sys) = self.sys else {
                return MemorySnapshot::default();
            };
            sys.refresh_memory_specifics(sysinfo::MemoryRefreshKind::everything());
            #[cfg(target_os = "macos")]
            let (active_bytes, inactive_bytes, cached_bytes) = read_macos_vm_breakdown();
            #[cfg(not(target_os = "macos"))]
            let (active_bytes, inactive_bytes, cached_bytes) = (None, None, 0);
            MemorySnapshot {
                total_bytes: sys.total_memory(),
                used_bytes: sys.used_memory(),
                available_bytes: sys.available_memory(),
                free_bytes: sys.free_memory(),
                cached_bytes,
                active_bytes,
                inactive_bytes,
                swap_total_bytes: sys.total_swap(),
                swap_used_bytes: sys.used_swap(),
                ..MemorySnapshot::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_meminfo_reads_detailed_counters() {
        let fixture = "\
MemTotal:       32768000 kB
MemFree:         8000000 kB
MemAvailable:   20000000 kB
Buffers:          500000 kB
Cached:          9000000 kB
Active:         11000000 kB
Inactive:        6000000 kB
SwapTotal:       8388608 kB
SwapFree:        6291456 kB
Shmem:            400000 kB
SReclaimable:    1200000 kB
";
        let mem = parse_proc_meminfo(fixture);
        assert_eq!(mem.total_bytes, 32_768_000 * 1024);
        assert_eq!(mem.available_bytes, 20_000_000 * 1024);
        assert_eq!(mem.used_bytes, 12_768_000 * 1024);
        assert_eq!(mem.free_bytes, 8_000_000 * 1024);
        assert_eq!(mem.buffers_bytes, 500_000 * 1024);
        assert_eq!(mem.cached_bytes, 9_000_000 * 1024);
        assert_eq!(mem.slab_reclaimable_bytes, 1_200_000 * 1024);
        assert_eq!(mem.active_bytes, Some(11_000_000 * 1024));
        assert_eq!(mem.inactive_bytes, Some(6_000_000 * 1024));
        assert_eq!(mem.shared_bytes, Some(400_000 * 1024));
        assert_eq!(mem.swap_total_bytes, 8_388_608 * 1024);
        assert_eq!(mem.swap_used_bytes, 2_097_152 * 1024);
    }

    #[test]
    fn parse_proc_meminfo_falls_back_when_mem_available_missing() {
        let fixture = "\
MemTotal:       1000 kB
MemFree:         200 kB
Buffers:         100 kB
Cached:          250 kB
SReclaimable:     50 kB
";
        let mem = parse_proc_meminfo(fixture);
        assert_eq!(mem.available_bytes, 600 * 1024);
        assert_eq!(mem.used_bytes, 400 * 1024);
    }

    #[test]
    fn parse_zram_mm_stat_parses_active_and_skips_empty_or_invalid() {
        let active = parse_zram_mm_stat("zram0", "1048576 262144 393216 0 393216 0 0 0 0\n")
            .expect("active zram must parse");
        assert_eq!(active.device, "zram0");
        assert_eq!(active.orig_data_bytes, 1_048_576);
        assert_eq!(active.compr_data_bytes, 262_144);
        assert_eq!(active.mem_used_total_bytes, 393_216);
        assert!((active.compression_ratio - 4.0).abs() < 0.001);

        assert!(parse_zram_mm_stat("zram1", "0 0 0 0 0 0 0 0 0\n").is_none());
        assert!(parse_zram_mm_stat("zram2", "bad data\n").is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn live_memory_sample_is_sane() {
        let mut collector = MemoryCollector::new();
        let mem = collector.sample();
        assert!(mem.total_bytes > 0);
        assert!(mem.used_bytes <= mem.total_bytes);
        assert!(mem.available_bytes <= mem.total_bytes);
    }

    #[test]
    fn compute_macos_vm_breakdown_scales_pages_and_guards_zero() {
        assert_eq!(
            compute_macos_vm_breakdown(16_384, 100, 50, 25),
            (Some(1_638_400), Some(819_200), 409_600)
        );
        assert_eq!(compute_macos_vm_breakdown(0, 100, 50, 25), (None, None, 0));
    }
}
