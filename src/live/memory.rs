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
    /// Page cache / cached files memory in bytes, when reported by the OS (Linux `Cached`, macOS `external + purgeable`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_bytes: Option<u64>,
    /// Kernel buffer cache memory in bytes, when reported by the OS (Linux `Buffers`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buffers_bytes: Option<u64>,
    /// Reclaimable kernel slab memory in bytes, when reported by the OS (Linux `SReclaimable`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slab_reclaimable_bytes: Option<u64>,
    /// Non-purgeable application memory in bytes, when reported by the OS (macOS `internal - purgeable`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_bytes: Option<u64>,
    /// Kernel-wired non-pageable physical memory in bytes, when reported by the OS (macOS `wire_count`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wired_bytes: Option<u64>,
    /// Memory occupied by the OS VM compressor in bytes, when reported by the OS (macOS `compressor_page_count`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_bytes: Option<u64>,
    /// Recently used memory (`Active`), when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_bytes: Option<u64>,
    /// Less recently used memory (`Inactive`), when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactive_bytes: Option<u64>,
    /// Shared memory (`Shmem`), when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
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
    let mut buffers_kib: Option<u64> = None;
    let mut cached_kib: Option<u64> = None;
    let mut sreclaimable_kib: Option<u64> = None;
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
            "Buffers" => buffers_kib = Some(val),
            "Cached" => cached_kib = Some(val),
            "SReclaimable" => sreclaimable_kib = Some(val),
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
    let buffers_bytes = buffers_kib.map(to_bytes);
    let cached_bytes = cached_kib.map(to_bytes);
    let slab_reclaimable_bytes = sreclaimable_kib.map(to_bytes);
    let available_bytes = avail_kib
        .map(to_bytes)
        .unwrap_or_else(|| {
            free_bytes
                .saturating_add(buffers_bytes.unwrap_or(0))
                .saturating_add(cached_bytes.unwrap_or(0))
                .saturating_add(slab_reclaimable_bytes.unwrap_or(0))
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
        app_bytes: None,
        wired_bytes: None,
        compressed_bytes: None,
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

/// Raw page counts copied out of macOS `vm_statistics64`.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MacosVmCounts {
    pub free: u64,
    pub active: u64,
    pub inactive: u64,
    pub wired: u64,
    pub speculative: u64,
    pub purgeable: u64,
    pub compressor: u64,
    pub external: u64,
    pub internal: u64,
}

/// Activity-Monitor-style disjoint macOS VM breakdown in bytes.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MacosVmBreakdown {
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub app_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub cached_bytes: u64,
    pub active_bytes: u64,
    pub inactive_bytes: u64,
}

/// Converts macOS `vm_statistics64` page counts into byte-granular disjoint VM categories.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn compute_macos_vm_breakdown(
    total_bytes: u64,
    page_size: u64,
    counts: MacosVmCounts,
) -> Option<MacosVmBreakdown> {
    if page_size == 0 {
        return None;
    }
    let app_pages = counts.internal.saturating_sub(counts.purgeable);
    let app_bytes = app_pages.saturating_mul(page_size);
    let wired_bytes = counts.wired.saturating_mul(page_size);
    let compressed_bytes = counts.compressor.saturating_mul(page_size);
    let used_bytes = app_pages
        .saturating_add(counts.wired)
        .saturating_add(counts.compressor)
        .saturating_mul(page_size)
        .min(total_bytes);
    let available_bytes = total_bytes.saturating_sub(used_bytes);
    let cached_bytes = counts
        .external
        .saturating_add(counts.purgeable)
        .saturating_mul(page_size);
    let free_bytes = counts
        .free
        .saturating_sub(counts.speculative)
        .saturating_mul(page_size)
        .min(total_bytes);
    Some(MacosVmBreakdown {
        used_bytes,
        available_bytes,
        free_bytes,
        app_bytes,
        wired_bytes,
        compressed_bytes,
        cached_bytes,
        active_bytes: counts.active.saturating_mul(page_size),
        inactive_bytes: counts.inactive.saturating_mul(page_size),
    })
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn read_macos_vm_breakdown(total_bytes: u64) -> Option<MacosVmBreakdown> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no memory-safety preconditions.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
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
        return None;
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
        return None;
    }
    // Copy fields out by value because `libc::vm_statistics64` is `#[repr(packed(8))]`.
    let counts = MacosVmCounts {
        free: u64::from(stat.free_count),
        active: u64::from(stat.active_count),
        inactive: u64::from(stat.inactive_count),
        wired: u64::from(stat.wire_count),
        speculative: u64::from(stat.speculative_count),
        purgeable: u64::from(stat.purgeable_count),
        compressor: u64::from(stat.compressor_page_count),
        external: u64::from(stat.external_page_count),
        internal: u64::from(stat.internal_page_count),
    };
    compute_macos_vm_breakdown(total_bytes, page_size as u64, counts)
}

/// Win32 `PERFORMANCE_INFORMATION` populated by `K32GetPerformanceInfo`.
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WinPerformanceInfo {
    pub cb: u32,
    pub commit_total: usize,
    pub commit_limit: usize,
    pub commit_peak: usize,
    pub physical_total: usize,
    pub physical_available: usize,
    pub system_cache: usize,
    pub kernel_total: usize,
    pub kernel_paged: usize,
    pub kernel_nonpaged: usize,
    pub page_size: usize,
    pub handle_count: u32,
    pub process_count: u32,
    pub thread_count: u32,
}

/// NT `SYSTEM_MEMORY_LIST_INFORMATION` returned by `NtQuerySystemInformation(80)`.
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WinMemoryListInfo {
    pub zero_page_count: usize,
    pub free_page_count: usize,
    pub modified_page_count: usize,
    pub modified_no_write_page_count: usize,
    pub bad_page_count: usize,
    pub page_count_by_priority: [usize; 8],
    pub repurposed_pages_by_priority: [usize; 8],
    pub modified_page_count_page_file: usize,
}

/// Disjoint Windows physical memory breakdown derived from performance and memory-list counters.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WinMemoryBreakdown {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub cached_bytes: Option<u64>,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

/// Computes disjoint Windows memory totals without double-counting `SystemCache`.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn compute_windows_memory_breakdown(
    perf: &WinPerformanceInfo,
    mem_list: Option<&WinMemoryListInfo>,
) -> Option<WinMemoryBreakdown> {
    let page_size = perf.page_size as u64;
    if page_size == 0 || perf.physical_total == 0 {
        return None;
    }
    let phys_total = perf.physical_total as u64;
    let phys_avail = perf.physical_available as u64;
    let total_bytes = phys_total.saturating_mul(page_size);
    let available_bytes = phys_avail.saturating_mul(page_size).min(total_bytes);
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let swap_total_bytes = (perf.commit_limit as u64)
        .saturating_sub(phys_total)
        .saturating_mul(page_size);
    let swap_used_bytes = (perf.commit_total as u64)
        .saturating_sub(phys_total)
        .saturating_mul(page_size)
        .min(swap_total_bytes);

    let (cached_bytes, free_bytes) = if let Some(list) = mem_list {
        let standby_pages = list
            .page_count_by_priority
            .iter()
            .fold(0u64, |acc, &p| acc.saturating_add(p as u64));
        let free_pages = (list.zero_page_count as u64).saturating_add(list.free_page_count as u64);
        let cached = standby_pages.saturating_mul(page_size).min(available_bytes);
        let free = free_pages
            .saturating_mul(page_size)
            .min(available_bytes.saturating_sub(cached));
        (Some(cached), free)
    } else {
        (None, available_bytes)
    };

    Some(WinMemoryBreakdown {
        total_bytes,
        used_bytes,
        available_bytes,
        free_bytes,
        cached_bytes,
        swap_total_bytes,
        swap_used_bytes,
    })
}

#[cfg(target_os = "windows")]
fn read_windows_memory_breakdown() -> Option<WinMemoryBreakdown> {
    const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
    #[link(name = "kernel32")]
    extern "system" {
        fn K32GetPerformanceInfo(
            p_performance_information: *mut WinPerformanceInfo,
            cb: u32,
        ) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(
            system_information_class: u32,
            system_information: *mut std::ffi::c_void,
            system_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    let mut perf = WinPerformanceInfo {
        cb: std::mem::size_of::<WinPerformanceInfo>() as u32,
        ..WinPerformanceInfo::default()
    };
    // SAFETY: `perf` is a valid writable `WinPerformanceInfo` with `cb` set to its byte size.
    let ok = unsafe { K32GetPerformanceInfo(&mut perf, perf.cb) };
    if ok == 0 {
        return None;
    }

    let mut mem_list = WinMemoryListInfo::default();
    let mut ret_len = 0u32;
    let list_sz = std::mem::size_of::<WinMemoryListInfo>() as u32;
    // SAFETY: `mem_list` is valid writable storage of size `list_sz`.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_MEMORY_LIST_INFORMATION,
            (&mut mem_list as *mut WinMemoryListInfo).cast(),
            list_sz,
            &mut ret_len,
        )
    };
    let mem_list_opt = (status >= 0 && (ret_len as usize) >= list_sz as usize).then_some(&mem_list);
    compute_windows_memory_breakdown(&perf, mem_list_opt)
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

        #[cfg(target_os = "windows")]
        {
            if let Some(win) = read_windows_memory_breakdown() {
                return MemorySnapshot {
                    total_bytes: win.total_bytes,
                    used_bytes: win.used_bytes,
                    available_bytes: win.available_bytes,
                    free_bytes: win.free_bytes,
                    cached_bytes: win.cached_bytes,
                    swap_total_bytes: win.swap_total_bytes,
                    swap_used_bytes: win.swap_used_bytes,
                    ..MemorySnapshot::default()
                };
            }
            let Some(ref mut sys) = self.sys else {
                return MemorySnapshot::default();
            };
            sys.refresh_memory_specifics(sysinfo::MemoryRefreshKind::everything());
            MemorySnapshot {
                total_bytes: sys.total_memory(),
                used_bytes: sys.used_memory(),
                available_bytes: sys.available_memory(),
                free_bytes: sys.free_memory(),
                swap_total_bytes: sys.total_swap(),
                swap_used_bytes: sys.used_swap(),
                ..MemorySnapshot::default()
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let Some(ref mut sys) = self.sys else {
                return MemorySnapshot::default();
            };
            sys.refresh_memory_specifics(sysinfo::MemoryRefreshKind::everything());
            let total_bytes = sys.total_memory();
            let swap_total_bytes = sys.total_swap();
            let swap_used_bytes = sys.used_swap();
            #[cfg(target_os = "macos")]
            {
                if let Some(vm) = read_macos_vm_breakdown(total_bytes) {
                    MemorySnapshot {
                        total_bytes,
                        used_bytes: vm.used_bytes,
                        available_bytes: vm.available_bytes,
                        free_bytes: vm.free_bytes,
                        cached_bytes: Some(vm.cached_bytes),
                        app_bytes: Some(vm.app_bytes),
                        wired_bytes: Some(vm.wired_bytes),
                        compressed_bytes: Some(vm.compressed_bytes),
                        active_bytes: Some(vm.active_bytes),
                        inactive_bytes: Some(vm.inactive_bytes),
                        swap_total_bytes,
                        swap_used_bytes,
                        ..MemorySnapshot::default()
                    }
                } else {
                    let used_bytes = sys.used_memory().min(total_bytes);
                    MemorySnapshot {
                        total_bytes,
                        used_bytes,
                        available_bytes: total_bytes.saturating_sub(used_bytes),
                        free_bytes: sys.free_memory().min(total_bytes),
                        swap_total_bytes,
                        swap_used_bytes,
                        ..MemorySnapshot::default()
                    }
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                MemorySnapshot {
                    total_bytes,
                    used_bytes: sys.used_memory(),
                    available_bytes: sys.available_memory(),
                    free_bytes: sys.free_memory(),
                    swap_total_bytes,
                    swap_used_bytes,
                    ..MemorySnapshot::default()
                }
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
        assert_eq!(mem.buffers_bytes, Some(500_000 * 1024));
        assert_eq!(mem.cached_bytes, Some(9_000_000 * 1024));
        assert_eq!(mem.slab_reclaimable_bytes, Some(1_200_000 * 1024));
        assert_eq!(mem.app_bytes, None);
        assert_eq!(mem.wired_bytes, None);
        assert_eq!(mem.compressed_bytes, None);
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
        #[cfg(target_os = "macos")]
        {
            let app = mem.app_bytes.expect("macOS app_bytes");
            let wired = mem.wired_bytes.expect("macOS wired_bytes");
            let comp = mem.compressed_bytes.expect("macOS compressed_bytes");
            assert!(mem.cached_bytes.is_some());
            assert_eq!(mem.buffers_bytes, None);
            assert_eq!(mem.slab_reclaimable_bytes, None);
            assert_eq!(mem.shared_bytes, None);
            assert_eq!(
                app.saturating_add(wired)
                    .saturating_add(comp)
                    .min(mem.total_bytes),
                mem.used_bytes
            );
            assert_eq!(mem.used_bytes + mem.available_bytes, mem.total_bytes);
        }
        #[cfg(target_os = "linux")]
        {
            assert!(mem.buffers_bytes.is_some());
            assert!(mem.cached_bytes.is_some());
            assert!(mem.slab_reclaimable_bytes.is_some());
            assert_eq!(mem.app_bytes, None);
            assert_eq!(mem.wired_bytes, None);
            assert_eq!(mem.compressed_bytes, None);
        }
    }

    #[test]
    fn compute_macos_vm_breakdown_scales_pages_and_guards_zero() {
        let counts = MacosVmCounts {
            free: 6_125,
            active: 466_552,
            inactive: 463_505,
            wired: 95_218,
            speculative: 5_964,
            purgeable: 38_225,
            compressor: 90_096,
            external: 494_653,
            internal: 441_368,
        };
        let total_bytes = 18u64 * 1024 * 1024 * 1024;
        let vm =
            compute_macos_vm_breakdown(total_bytes, 16_384, counts).expect("macOS VM breakdown");
        let app_pages = 441_368u64 - 38_225;
        assert_eq!(vm.app_bytes, app_pages * 16_384);
        assert_eq!(vm.wired_bytes, 95_218 * 16_384);
        assert_eq!(vm.compressed_bytes, 90_096 * 16_384);
        assert_eq!(
            vm.used_bytes,
            vm.app_bytes + vm.wired_bytes + vm.compressed_bytes
        );
        assert_eq!(vm.available_bytes, total_bytes - vm.used_bytes);
        assert_eq!(vm.used_bytes + vm.available_bytes, total_bytes);
        assert_eq!(vm.cached_bytes, (494_653 + 38_225) * 16_384);
        assert_eq!(vm.free_bytes, (6_125 - 5_964) * 16_384);
        assert_eq!(vm.active_bytes, 466_552 * 16_384);
        assert_eq!(vm.inactive_bytes, 463_505 * 16_384);

        // Guard purgeable > internal and speculative > free via saturating_sub.
        let clamped_total = 1024 * 4_096;
        let clamped = compute_macos_vm_breakdown(
            clamped_total,
            4_096,
            MacosVmCounts {
                free: 10,
                active: 20,
                inactive: 30,
                wired: 5,
                speculative: 50,
                purgeable: 100,
                compressor: 4,
                external: 12,
                internal: 40,
            },
        )
        .expect("clamped breakdown");
        assert_eq!(clamped.app_bytes, 0);
        assert_eq!(clamped.free_bytes, 0);
        assert_eq!(clamped.used_bytes, (5 + 4) * 4_096);
        assert_eq!(clamped.available_bytes, clamped_total - clamped.used_bytes);
        assert_eq!(clamped.cached_bytes, (12 + 100) * 4_096);

        assert_eq!(compute_macos_vm_breakdown(total_bytes, 0, counts), None);
    }

    #[test]
    fn memory_snapshot_serialization_omits_none_fields() {
        let linux = parse_proc_meminfo(
            "MemTotal: 1000 kB\nMemFree: 200 kB\nMemAvailable: 600 kB\nBuffers: 50 kB\nCached: 250 kB\nSReclaimable: 40 kB\nActive: 300 kB\nInactive: 100 kB\nShmem: 20 kB\nSwapTotal: 500 kB\nSwapFree: 400 kB\n",
        );
        let linux_keys = crate::live::tests::serialized_struct_keys(&linux);
        for present in [
            "cached_bytes",
            "buffers_bytes",
            "slab_reclaimable_bytes",
            "active_bytes",
            "inactive_bytes",
            "shared_bytes",
        ] {
            assert!(
                linux_keys.contains(&present),
                "missing {present} in {linux_keys:?}"
            );
        }
        for absent in ["app_bytes", "wired_bytes", "compressed_bytes"] {
            assert!(
                !linux_keys.contains(&absent),
                "unexpected {absent} in {linux_keys:?}"
            );
        }

        let mac = MemorySnapshot {
            total_bytes: 16,
            used_bytes: 10,
            available_bytes: 6,
            free_bytes: 1,
            cached_bytes: Some(4),
            app_bytes: Some(5),
            wired_bytes: Some(3),
            compressed_bytes: Some(2),
            active_bytes: Some(6),
            inactive_bytes: Some(4),
            ..MemorySnapshot::default()
        };
        let mac_keys = crate::live::tests::serialized_struct_keys(&mac);
        for present in [
            "cached_bytes",
            "app_bytes",
            "wired_bytes",
            "compressed_bytes",
            "active_bytes",
            "inactive_bytes",
        ] {
            assert!(
                mac_keys.contains(&present),
                "missing {present} in {mac_keys:?}"
            );
        }
        for absent in ["buffers_bytes", "slab_reclaimable_bytes", "shared_bytes"] {
            assert!(
                !mac_keys.contains(&absent),
                "unexpected {absent} in {mac_keys:?}"
            );
        }

        let minimal_keys = crate::live::tests::serialized_struct_keys(&MemorySnapshot::default());
        assert_eq!(
            minimal_keys,
            vec![
                "total_bytes",
                "used_bytes",
                "available_bytes",
                "free_bytes",
                "swap_total_bytes",
                "swap_used_bytes",
                "zram",
            ]
        );
    }

    #[test]
    fn win_memory_structs_match_abi() {
        let usz = std::mem::size_of::<usize>();
        assert_eq!(
            std::mem::size_of::<WinPerformanceInfo>(),
            if usz == 8 { 104 } else { 56 }
        );
        assert_eq!(std::mem::offset_of!(WinPerformanceInfo, cb), 0);
        assert_eq!(std::mem::offset_of!(WinPerformanceInfo, commit_total), usz);
        assert_eq!(
            std::mem::offset_of!(WinPerformanceInfo, handle_count),
            11 * usz
        );
        assert_eq!(std::mem::size_of::<WinMemoryListInfo>(), 22 * usz);
        assert_eq!(
            std::mem::offset_of!(WinMemoryListInfo, page_count_by_priority),
            5 * usz
        );
        assert_eq!(
            std::mem::offset_of!(WinMemoryListInfo, modified_page_count_page_file),
            21 * usz
        );
    }

    #[test]
    fn compute_windows_memory_breakdown_splits_standby_and_free_disjointly() {
        let perf = WinPerformanceInfo {
            cb: std::mem::size_of::<WinPerformanceInfo>() as u32,
            physical_total: 1_000,
            physical_available: 600,
            commit_total: 1_050,
            commit_limit: 1_500,
            page_size: 4_096,
            ..WinPerformanceInfo::default()
        };
        let mut list = WinMemoryListInfo {
            zero_page_count: 100,
            free_page_count: 50,
            ..WinMemoryListInfo::default()
        };
        list.page_count_by_priority[5] = 400;
        list.page_count_by_priority[1] = 50;

        let bd = compute_windows_memory_breakdown(&perf, Some(&list)).expect("must compute");
        assert_eq!(bd.total_bytes, 1_000 * 4_096);
        assert_eq!(bd.available_bytes, 600 * 4_096);
        assert_eq!(bd.used_bytes, 400 * 4_096);
        assert_eq!(bd.cached_bytes, Some(450 * 4_096));
        assert_eq!(bd.free_bytes, 150 * 4_096);
        assert_eq!(
            bd.used_bytes + bd.cached_bytes.unwrap() + bd.free_bytes,
            bd.total_bytes
        );
        assert_eq!(bd.swap_total_bytes, 500 * 4_096);
        assert_eq!(bd.swap_used_bytes, 50 * 4_096);

        // Fallback when SystemMemoryListInformation is unavailable.
        let fallback = compute_windows_memory_breakdown(&perf, None).expect("must compute");
        assert_eq!(fallback.cached_bytes, None);
        assert_eq!(fallback.free_bytes, fallback.available_bytes);

        // Standby exceeding physical_available clamps cleanly without underflow.
        let mut inflated = list;
        inflated.page_count_by_priority[5] = 900;
        let clamped = compute_windows_memory_breakdown(&perf, Some(&inflated)).expect("must clamp");
        assert_eq!(clamped.cached_bytes, Some(clamped.available_bytes));
        assert_eq!(clamped.free_bytes, 0);

        // Invalid page size or total returns None.
        let zero_ps = WinPerformanceInfo {
            page_size: 0,
            ..perf
        };
        assert_eq!(
            compute_windows_memory_breakdown(&zero_ps, Some(&list)),
            None
        );
    }
}
