// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live CPU topology, utilization breakdown, frequency, and scheduler metrics.

use serde::Serialize;

/// Classification of a logical CPU core within a heterogeneous or uniform topology.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[non_exhaustive]
pub enum CoreKind {
    /// Uniform core (or topology could not distinguish performance tiers).
    #[default]
    Standard,
    /// High-performance (P) core.
    Performance,
    /// High-efficiency (E) core.
    Efficiency,
}

/// Static CPU core topology and optional P/E hybrid classification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct CpuTopology {
    /// Number of physical cores, if reported by the OS.
    pub physical_cores: Option<usize>,
    /// Total number of logical CPU threads.
    pub logical_cores: usize,
    /// Logical thread count on performance cores, when hybrid topology is detected.
    pub p_cores: Option<usize>,
    /// Logical thread count on efficiency cores, when hybrid topology is detected.
    pub e_cores: Option<usize>,
    /// Per-logical-core classification indexed by OS CPU id.
    pub per_core_kind: Vec<CoreKind>,
}

/// Percentage breakdown of CPU time over the last sampling interval (`0.0..=100.0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CpuUsage {
    /// Total busy CPU percentage (excluding idle and iowait).
    pub total_pct: f32,
    /// Un-niced user-space execution percentage, when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_pct: Option<f32>,
    /// Niced user-space execution percentage, when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nice_pct: Option<f32>,
    /// Kernel-space execution percentage, when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_pct: Option<f32>,
    /// Percentage waiting for outstanding I/O operations, when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iowait_pct: Option<f32>,
    /// Hardware interrupt servicing percentage, when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub irq_pct: Option<f32>,
    /// Software interrupt servicing percentage, when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub softirq_pct: Option<f32>,
    /// Time stolen by a hypervisor for other virtual CPUs, when reported by the OS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steal_pct: Option<f32>,
    /// Idle CPU percentage.
    pub idle_pct: f32,
}

/// Live metrics for a single logical CPU core.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CoreSnapshot {
    /// Zero-based logical CPU identifier.
    pub id: usize,
    /// Core performance tier classification.
    pub kind: CoreKind,
    /// Utilization breakdown for this logical core.
    pub usage: CpuUsage,
    /// Current operating frequency in MHz, if reported.
    pub freq_mhz: Option<u64>,
}

/// Aggregate and per-core CPU telemetry over the last sampling interval.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CpuSnapshot {
    /// System-wide aggregate utilization across all logical cores.
    pub total: CpuUsage,
    /// Per-logical-core snapshots sorted by core id.
    pub cores: Vec<CoreSnapshot>,
    /// Average current frequency across reporting cores, in MHz.
    pub avg_freq_mhz: Option<u64>,
    /// Context switches per second, when reported by the OS.
    pub context_switches_per_sec: Option<f64>,
    /// Hardware interrupts per second, when reported by the OS.
    pub interrupts_per_sec: Option<f64>,
    /// Number of currently runnable tasks, when reported by the OS.
    pub procs_running: Option<u32>,
    /// Number of tasks blocked waiting on I/O, when reported by the OS.
    pub procs_blocked: Option<u32>,
}

/// Raw cumulative jiffies parsed from a `/proc/stat` `cpu` line.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CpuJiffies {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

/// Parsed snapshot of `/proc/stat`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProcStat {
    pub total: CpuJiffies,
    pub cores: Vec<(usize, CpuJiffies)>,
    pub intr: Option<u64>,
    pub ctxt: Option<u64>,
    pub procs_running: Option<u32>,
    pub procs_blocked: Option<u32>,
}

/// Parses a single `/proc/stat` `cpu*` counter tuple (supports 7-field and 8+-field kernels).
#[cfg(any(target_os = "linux", test))]
fn parse_cpu_jiffies_fields(fields: &[&str]) -> Option<CpuJiffies> {
    if fields.len() < 4 {
        return None;
    }
    let parse = |idx: usize| -> u64 { fields.get(idx).and_then(|s| s.parse().ok()).unwrap_or(0) };
    Some(CpuJiffies {
        user: fields[0].parse().ok()?,
        nice: fields[1].parse().ok()?,
        system: fields[2].parse().ok()?,
        idle: fields[3].parse().ok()?,
        iowait: parse(4),
        irq: parse(5),
        softirq: parse(6),
        steal: parse(7),
    })
}

/// Parses `/proc/stat` into aggregate/per-core CPU counters and scheduler totals.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_stat(content: &str) -> Option<ProcStat> {
    let mut out = ProcStat::default();
    let mut saw_total = false;

    for line in content.lines() {
        let mut parts = line.split_ascii_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if key == "cpu" {
            let fields: Vec<&str> = parts.collect();
            out.total = parse_cpu_jiffies_fields(&fields)?;
            saw_total = true;
        } else if let Some(rest) = key.strip_prefix("cpu") {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(id) = rest.parse::<usize>() {
                    let fields: Vec<&str> = parts.collect();
                    if let Some(jiffies) = parse_cpu_jiffies_fields(&fields) {
                        out.cores.push((id, jiffies));
                    }
                }
            }
        } else if key == "intr" {
            out.intr = parts.next().and_then(|s| s.parse().ok());
        } else if key == "ctxt" {
            out.ctxt = parts.next().and_then(|s| s.parse().ok());
        } else if key == "procs_running" {
            out.procs_running = parts.next().and_then(|s| s.parse().ok());
        } else if key == "procs_blocked" {
            out.procs_blocked = parts.next().and_then(|s| s.parse().ok());
        }
    }

    if !saw_total {
        return None;
    }
    out.cores.sort_by_key(|(id, _)| *id);
    Some(out)
}

/// Returns a zeroed [`CpuUsage`] preserving all 7 Linux `/proc/stat` breakdown keys.
#[cfg(any(target_os = "linux", test))]
fn zero_linux_cpu_usage() -> CpuUsage {
    CpuUsage {
        total_pct: 0.0,
        user_pct: Some(0.0),
        nice_pct: Some(0.0),
        system_pct: Some(0.0),
        iowait_pct: Some(0.0),
        irq_pct: Some(0.0),
        softirq_pct: Some(0.0),
        steal_pct: Some(0.0),
        idle_pct: 0.0,
    }
}

/// Returns a zeroed [`CpuUsage`] preserving the 3 supported Mach breakdown keys.
#[cfg(any(target_os = "macos", test))]
fn zero_macos_cpu_usage() -> CpuUsage {
    CpuUsage {
        total_pct: 0.0,
        user_pct: Some(0.0),
        nice_pct: Some(0.0),
        system_pct: Some(0.0),
        iowait_pct: None,
        irq_pct: None,
        softirq_pct: None,
        steal_pct: None,
        idle_pct: 0.0,
    }
}

/// Raw per-core counters returned by `NtQuerySystemInformation(SystemProcessorPerformanceInformation)`.
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WinCpuPerfInfo {
    pub idle_time: i64,
    pub kernel_time: i64,
    pub user_time: i64,
    pub dpc_time: i64,
    pub interrupt_time: i64,
    pub interrupt_count: u32,
    pub _reserved: u32,
}

/// Returns a zeroed [`CpuUsage`] preserving the 4 supported Windows NT breakdown keys.
#[cfg(any(target_os = "windows", test))]
fn zero_windows_cpu_usage() -> CpuUsage {
    CpuUsage {
        total_pct: 0.0,
        user_pct: Some(0.0),
        nice_pct: None,
        system_pct: Some(0.0),
        iowait_pct: None,
        irq_pct: Some(0.0),
        softirq_pct: Some(0.0),
        steal_pct: None,
        idle_pct: 0.0,
    }
}

#[cfg(any(target_os = "windows", test))]
fn win_cpu_perf_deltas(prev: WinCpuPerfInfo, curr: WinCpuPerfInfo) -> (u64, u64, u64, u64, u64) {
    let pos_delta = |c: i64, p: i64| c.saturating_sub(p).max(0) as u64;
    let d_idle = pos_delta(curr.idle_time, prev.idle_time);
    let d_kern = pos_delta(curr.kernel_time, prev.kernel_time);
    let d_user = pos_delta(curr.user_time, prev.user_time);
    let d_dpc_raw = pos_delta(curr.dpc_time, prev.dpc_time);
    let d_int_raw = pos_delta(curr.interrupt_time, prev.interrupt_time);
    // In Windows SPPI, `kernel_time` includes `idle_time`, `dpc_time`, and `interrupt_time`.
    let busy_kern = d_kern.saturating_sub(d_idle);
    let d_int = d_int_raw.min(busy_kern);
    let d_dpc = d_dpc_raw.min(busy_kern.saturating_sub(d_int));
    let d_sys = busy_kern.saturating_sub(d_int).saturating_sub(d_dpc);
    (d_idle, d_user, d_sys, d_int, d_dpc)
}

#[cfg(any(target_os = "windows", test))]
fn win_cpu_usage_from_sums(idle: u128, user: u128, sys: u128, irq: u128, dpc: u128) -> CpuUsage {
    let busy = user
        .saturating_add(sys)
        .saturating_add(irq)
        .saturating_add(dpc);
    let total = busy.saturating_add(idle);
    if total == 0 {
        return zero_windows_cpu_usage();
    }
    let pct = |v: u128| ((v as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32;
    CpuUsage {
        total_pct: pct(busy),
        user_pct: Some(pct(user)),
        nice_pct: None,
        system_pct: Some(pct(sys)),
        iowait_pct: None,
        irq_pct: Some(pct(irq)),
        softirq_pct: Some(pct(dpc)),
        steal_pct: None,
        idle_pct: pct(idle),
    }
}

/// Computes utilization breakdown for a single Windows logical core between two NT SPPI samples.
#[cfg(test)]
pub(crate) fn diff_win_cpu_perf_core(prev: WinCpuPerfInfo, curr: WinCpuPerfInfo) -> CpuUsage {
    let (d_idle, d_user, d_sys, d_int, d_dpc) = win_cpu_perf_deltas(prev, curr);
    win_cpu_usage_from_sums(
        u128::from(d_idle),
        u128::from(d_user),
        u128::from(d_sys),
        u128::from(d_int),
        u128::from(d_dpc),
    )
}

/// Computes aggregate/per-core CPU utilization and interrupt rate between two NT SPPI snapshots.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn diff_win_cpu_perf(
    prev: &[WinCpuPerfInfo],
    curr: &[WinCpuPerfInfo],
    elapsed_secs: f64,
) -> (CpuUsage, Vec<CpuUsage>, Option<f64>) {
    let matched = prev.len().min(curr.len());
    let mut sum_idle = 0u128;
    let mut sum_user = 0u128;
    let mut sum_sys = 0u128;
    let mut sum_int = 0u128;
    let mut sum_dpc = 0u128;
    let mut sum_intr_count = 0u64;
    let mut cores = Vec::with_capacity(curr.len());

    for (idx, &c) in curr.iter().enumerate() {
        if let Some(&p) = prev.get(idx) {
            let (d_idle, d_user, d_sys, d_int, d_dpc) = win_cpu_perf_deltas(p, c);
            sum_idle = sum_idle.saturating_add(u128::from(d_idle));
            sum_user = sum_user.saturating_add(u128::from(d_user));
            sum_sys = sum_sys.saturating_add(u128::from(d_sys));
            sum_int = sum_int.saturating_add(u128::from(d_int));
            sum_dpc = sum_dpc.saturating_add(u128::from(d_dpc));
            sum_intr_count = sum_intr_count
                .saturating_add(u64::from(c.interrupt_count.wrapping_sub(p.interrupt_count)));
            cores.push(win_cpu_usage_from_sums(
                u128::from(d_idle),
                u128::from(d_user),
                u128::from(d_sys),
                u128::from(d_int),
                u128::from(d_dpc),
            ));
        } else {
            cores.push(zero_windows_cpu_usage());
        }
    }

    let total = win_cpu_usage_from_sums(sum_idle, sum_user, sum_sys, sum_int, sum_dpc);
    let intr_per_sec = if matched > 0 && elapsed_secs.is_finite() && elapsed_secs > 0.0 {
        Some(sum_intr_count as f64 / elapsed_secs)
    } else {
        None
    };
    (total, cores, intr_per_sec)
}

/// Computes Windows context switches per second from two `u32` counters with wrap handling.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn diff_win_context_switches(prev: u32, curr: u32, elapsed_secs: f64) -> Option<f64> {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return None;
    }
    Some(f64::from(curr.wrapping_sub(prev)) / elapsed_secs)
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn GetActiveProcessorGroupCount() -> u16;
    fn GetActiveProcessorCount(group_number: u16) -> u32;
}

#[cfg(target_os = "windows")]
#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut std::ffi::c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtQuerySystemInformationEx(
        system_information_class: u32,
        input_buffer: *const std::ffi::c_void,
        input_buffer_length: u32,
        system_information: *mut std::ffi::c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(target_os = "windows")]
fn sample_win_cpu_perf_group(group: u16, hint_cores: usize) -> Option<Vec<WinCpuPerfInfo>> {
    const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION: u32 = 8;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    let elem_sz = std::mem::size_of::<WinCpuPerfInfo>();
    let mut buf = vec![WinCpuPerfInfo::default(); hint_cores.max(1)];
    let mut ret_len = 0u32;
    let byte_len = (buf.len().saturating_mul(elem_sz)).min(u32::MAX as usize) as u32;
    // SAFETY: `group` is a valid `u16` input selector and `buf` is a writable `WinCpuPerfInfo` slice.
    let mut status = unsafe {
        NtQuerySystemInformationEx(
            SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
            (&group as *const u16).cast(),
            std::mem::size_of::<u16>() as u32,
            buf.as_mut_ptr().cast(),
            byte_len,
            &mut ret_len,
        )
    };
    if status == STATUS_INFO_LENGTH_MISMATCH && ret_len > 0 {
        let needed = (ret_len as usize).div_ceil(elem_sz).max(1);
        buf.resize(needed, WinCpuPerfInfo::default());
        ret_len = 0;
        let retry_len = (buf.len().saturating_mul(elem_sz)).min(u32::MAX as usize) as u32;
        // SAFETY: `buf` was resized to hold at least `ret_len` bytes of `WinCpuPerfInfo`.
        status = unsafe {
            NtQuerySystemInformationEx(
                SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
                (&group as *const u16).cast(),
                std::mem::size_of::<u16>() as u32,
                buf.as_mut_ptr().cast(),
                retry_len,
                &mut ret_len,
            )
        };
    }
    if status < 0 {
        return None;
    }
    let count = ((ret_len as usize) / elem_sz).min(buf.len());
    buf.truncate(count);
    (!buf.is_empty()).then_some(buf)
}

#[cfg(target_os = "windows")]
fn sample_win_cpu_perf_single_group(hint_cores: usize) -> Option<Vec<WinCpuPerfInfo>> {
    const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION: u32 = 8;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    let elem_sz = std::mem::size_of::<WinCpuPerfInfo>();
    let mut buf = vec![WinCpuPerfInfo::default(); hint_cores.max(1)];
    let mut ret_len = 0u32;
    let byte_len = (buf.len().saturating_mul(elem_sz)).min(u32::MAX as usize) as u32;
    // SAFETY: `buf` is a contiguous writable array of `WinCpuPerfInfo` with length `byte_len`.
    let mut status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
            buf.as_mut_ptr().cast(),
            byte_len,
            &mut ret_len,
        )
    };
    if status == STATUS_INFO_LENGTH_MISMATCH && ret_len > 0 {
        let needed = (ret_len as usize).div_ceil(elem_sz).max(1);
        buf.resize(needed, WinCpuPerfInfo::default());
        ret_len = 0;
        let retry_len = (buf.len().saturating_mul(elem_sz)).min(u32::MAX as usize) as u32;
        // SAFETY: `buf` was resized to hold at least `ret_len` bytes of `WinCpuPerfInfo`.
        status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
                buf.as_mut_ptr().cast(),
                retry_len,
                &mut ret_len,
            )
        };
    }
    if status < 0 {
        return None;
    }
    let count = ((ret_len as usize) / elem_sz).min(buf.len());
    buf.truncate(count);
    (!buf.is_empty()).then_some(buf)
}

#[cfg(target_os = "windows")]
fn sample_win_cpu_perf(hint_cores: usize) -> Option<Vec<WinCpuPerfInfo>> {
    // SAFETY: `GetActiveProcessorGroupCount` has no preconditions.
    let group_count = unsafe { GetActiveProcessorGroupCount() };
    if group_count == 0 {
        return None;
    }
    let mut all_cores = Vec::with_capacity(hint_cores.max(1));
    for group in 0..group_count {
        // SAFETY: `group` is in `0..group_count`.
        let expected = unsafe { GetActiveProcessorCount(group) } as usize;
        if let Some(mut group_cores) = sample_win_cpu_perf_group(group, expected.max(1)) {
            all_cores.append(&mut group_cores);
        } else if group_count == 1 {
            return sample_win_cpu_perf_single_group(expected.max(hint_cores).max(1));
        } else {
            // Avoid returning partial processor groups on >64-core systems.
            return None;
        }
    }
    (!all_cores.is_empty()).then_some(all_cores)
}

#[cfg(target_os = "windows")]
fn sample_win_context_switches() -> Option<u32> {
    const SYSTEM_PERFORMANCE_INFORMATION: u32 = 2;
    const CONTEXT_SWITCHES_OFFSET: usize = 0x128;
    let mut buf = [0u64; 64];
    let byte_len = std::mem::size_of_val(&buf) as u32;
    let mut ret_len = 0u32;
    // SAFETY: `buf` is 512 bytes of zeroed, 8-byte-aligned writable stack memory.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PERFORMANCE_INFORMATION,
            buf.as_mut_ptr().cast(),
            byte_len,
            &mut ret_len,
        )
    };
    if status < 0 || (ret_len as usize) < CONTEXT_SWITCHES_OFFSET + std::mem::size_of::<u32>() {
        return None;
    }
    // SAFETY: `buf` is initialized `[u64; 64]` (512 bytes) and `CONTEXT_SWITCHES_OFFSET + 4 <= 512`.
    let bytes = unsafe {
        std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), std::mem::size_of_val(&buf))
    };
    let field: [u8; 4] = bytes[CONTEXT_SWITCHES_OFFSET..CONTEXT_SWITCHES_OFFSET + 4]
        .try_into()
        .ok()?;
    Some(u32::from_le_bytes(field))
}

/// Computes percentage CPU utilization between two `/proc/stat` counter samples.
///
/// Counter decreases clamp to zero via `saturating_sub`, and zero elapsed deltas yield
/// zeroed Linux breakdown counters (`Some(0.0)` for all 7 fields).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn diff_cpu_jiffies(prev: CpuJiffies, curr: CpuJiffies) -> CpuUsage {
    let user = curr.user.saturating_sub(prev.user);
    let nice = curr.nice.saturating_sub(prev.nice);
    let system = curr.system.saturating_sub(prev.system);
    let idle = curr.idle.saturating_sub(prev.idle);
    let iowait = curr.iowait.saturating_sub(prev.iowait);
    let irq = curr.irq.saturating_sub(prev.irq);
    let softirq = curr.softirq.saturating_sub(prev.softirq);
    let steal = curr.steal.saturating_sub(prev.steal);

    let total = user
        .saturating_add(nice)
        .saturating_add(system)
        .saturating_add(idle)
        .saturating_add(iowait)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    if total == 0 {
        return zero_linux_cpu_usage();
    }

    let pct = |v: u64| ((v as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32;
    let busy = total.saturating_sub(idle.saturating_add(iowait));
    CpuUsage {
        total_pct: pct(busy),
        user_pct: Some(pct(user)),
        nice_pct: Some(pct(nice)),
        system_pct: Some(pct(system)),
        iowait_pct: Some(pct(iowait)),
        irq_pct: Some(pct(irq)),
        softirq_pct: Some(pct(softirq)),
        steal_pct: Some(pct(steal)),
        idle_pct: pct(idle),
    }
}

/// Parses per-core `cpu MHz` readings from `/proc/cpuinfo` as a fallback when cpufreq is absent.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_cpuinfo_mhz(content: &str) -> Vec<(usize, u64)> {
    let mut out = Vec::new();
    let mut current_id: Option<usize> = None;

    for line in content.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if key == "processor" {
            current_id = val.parse::<usize>().ok();
        } else if key == "cpu MHz" {
            if let (Some(id), Ok(mhz)) = (current_id, val.parse::<f64>()) {
                if mhz.is_finite() && mhz > 0.0 {
                    out.push((id, mhz.round() as u64));
                }
            }
        }
    }
    out.sort_by_key(|(id, _)| *id);
    out
}

/// Classifies logical CPU cores into P/E tiers from `(max_freq_khz, cpu_ids)` cpufreq policies.
///
/// Only distinguishes hybrid cores when exactly two distinct max-frequency tiers cover every
/// logical CPU `0..logical` exactly once.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify_linux_core_kinds(
    logical: usize,
    policies: &[(u64, Vec<usize>)],
) -> (Option<usize>, Option<usize>, Vec<CoreKind>) {
    let mut kinds = vec![CoreKind::Standard; logical];
    if logical == 0 || policies.is_empty() {
        return (None, None, kinds);
    }

    let mut freqs: Vec<u64> = policies.iter().map(|(f, _)| *f).collect();
    freqs.sort_unstable();
    freqs.dedup();
    if freqs.len() != 2 {
        return (None, None, kinds);
    }
    let high_freq = freqs[1];

    let mut seen = vec![false; logical];
    let mut p_count = 0usize;
    let mut e_count = 0usize;
    for (freq, cpus) in policies {
        for &cpu in cpus {
            if cpu >= logical || seen[cpu] {
                return (None, None, vec![CoreKind::Standard; logical]);
            }
            seen[cpu] = true;
            if *freq == high_freq {
                kinds[cpu] = CoreKind::Performance;
                p_count += 1;
            } else {
                kinds[cpu] = CoreKind::Efficiency;
                e_count += 1;
            }
        }
    }

    if p_count + e_count != logical || p_count == 0 || e_count == 0 {
        return (None, None, vec![CoreKind::Standard; logical]);
    }
    (Some(p_count), Some(e_count), kinds)
}

/// Computes per-core and aggregate CPU usage from two Mach `PROCESSOR_CPU_LOAD_INFO` samples.
///
/// Each element is `[user, system, idle, nice]` (matching `CPU_STATE_*`). Wrapping subtraction
/// handles 32-bit `natural_t` counter rollover cleanly.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn diff_mach_cpu_ticks(
    prev: &[[u32; 4]],
    curr: &[[u32; 4]],
) -> (CpuUsage, Vec<CpuUsage>) {
    let mut per_core = Vec::with_capacity(curr.len());
    let mut sum_user = 0u64;
    let mut sum_sys = 0u64;
    let mut sum_idle = 0u64;
    let mut sum_nice = 0u64;

    let ticks_to_usage = |u: u64, s: u64, i: u64, n: u64| -> CpuUsage {
        let total = u.saturating_add(s).saturating_add(i).saturating_add(n);
        if total == 0 {
            return zero_macos_cpu_usage();
        }
        let pct = |v: u64| ((v as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32;
        let busy = u.saturating_add(s).saturating_add(n);
        CpuUsage {
            total_pct: pct(busy),
            user_pct: Some(pct(u)),
            nice_pct: Some(pct(n)),
            system_pct: Some(pct(s)),
            iowait_pct: None,
            irq_pct: None,
            softirq_pct: None,
            steal_pct: None,
            idle_pct: pct(i),
        }
    };

    for (idx, c) in curr.iter().enumerate() {
        let Some(p) = prev.get(idx) else {
            per_core.push(zero_macos_cpu_usage());
            continue;
        };
        let u = u64::from(c[0].wrapping_sub(p[0]));
        let s = u64::from(c[1].wrapping_sub(p[1]));
        let i = u64::from(c[2].wrapping_sub(p[2]));
        let n = u64::from(c[3].wrapping_sub(p[3]));
        sum_user = sum_user.saturating_add(u);
        sum_sys = sum_sys.saturating_add(s);
        sum_idle = sum_idle.saturating_add(i);
        sum_nice = sum_nice.saturating_add(n);
        per_core.push(ticks_to_usage(u, s, i, n));
    }

    (
        ticks_to_usage(sum_user, sum_sys, sum_idle, sum_nice),
        per_core,
    )
}

/// Detects static CPU core topology, including P/E classification where supported.
pub(crate) fn detect_cpu_topology() -> CpuTopology {
    let physical_cores = sysinfo::System::physical_core_count().ok();
    let logical_cores = detect_os_logical_cores();

    #[cfg(target_os = "linux")]
    {
        let policies = read_linux_cpufreq_policies();
        let (p_cores, e_cores, per_core_kind) = classify_linux_core_kinds(logical_cores, &policies);
        CpuTopology {
            physical_cores,
            logical_cores,
            p_cores,
            e_cores,
            per_core_kind,
        }
    }

    #[cfg(target_os = "macos")]
    {
        let (p_cores, e_cores, per_core_kind) = detect_macos_core_kinds(logical_cores);
        CpuTopology {
            physical_cores,
            logical_cores,
            p_cores,
            e_cores,
            per_core_kind,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        CpuTopology {
            physical_cores,
            logical_cores,
            p_cores: None,
            e_cores: None,
            per_core_kind: vec![CoreKind::Standard; logical_cores],
        }
    }
}

#[cfg(target_os = "linux")]
fn read_linux_cpufreq_policies() -> Vec<(u64, Vec<usize>)> {
    let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu/cpufreq") else {
        return Vec::new();
    };
    let mut policies = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Ok(max_raw) = std::fs::read_to_string(path.join("cpuinfo_max_freq")) else {
            continue;
        };
        let Ok(max_freq) = max_raw.trim().parse::<u64>() else {
            continue;
        };
        let Ok(cpus_raw) = std::fs::read_to_string(path.join("affected_cpus")) else {
            continue;
        };
        let cpus: Vec<usize> = cpus_raw
            .split_whitespace()
            .filter_map(|s| s.parse::<usize>().ok())
            .collect();
        if !cpus.is_empty() {
            policies.push((max_freq, cpus));
        }
    }
    policies
}

fn fallback_available_parallelism() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(0)
}

/// Returns the OS-reported logical CPU count (ignoring affinity masks and cgroup quotas)
/// so `per_core_kind` stays aligned with `/proc/stat` and Mach CPU indices.
fn detect_os_logical_cores() -> usize {
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string("/proc/stat") {
            if let Some(parsed) = parse_proc_stat(&stat) {
                if let Some(max_id) = parsed.cores.iter().map(|(id, _)| *id).max() {
                    return max_id + 1;
                }
            }
        }
        // SAFETY: `sysconf(_SC_NPROCESSORS_CONF)` has no memory-safety preconditions.
        let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) };
        if n > 0 {
            return n as usize;
        }
        fallback_available_parallelism()
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(n) = macos_sysctl_u32("hw.logicalcpu") {
            if n > 0 {
                return n as usize;
            }
        }
        // SAFETY: `sysconf(_SC_NPROCESSORS_ONLN)` has no memory-safety preconditions.
        let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        if n > 0 {
            return n as usize;
        }
        fallback_available_parallelism()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        if let Ok(sys) = sysinfo::System::new_with_specifics(
            sysinfo::RefreshKind::nothing().with_cpu(sysinfo::CpuRefreshKind::nothing()),
        ) {
            let count = sys.cpus().len();
            if count > 0 {
                return count;
            }
        }
        fallback_available_parallelism()
    }
}

#[cfg(target_os = "macos")]
fn macos_sysctl_u32(key: &str) -> Option<u32> {
    extern "C" {
        fn sysctlbyname(
            name: *const std::ffi::c_char,
            oldp: *mut std::ffi::c_void,
            oldlenp: *mut usize,
            newp: *mut std::ffi::c_void,
            newlen: usize,
        ) -> i32;
    }

    let name = std::ffi::CString::new(key).ok()?;
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>();
    // SAFETY: `name` is NUL-terminated; `value` holds `size` writable bytes.
    let ret = unsafe {
        sysctlbyname(
            name.as_ptr(),
            &mut value as *mut u32 as *mut std::ffi::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (ret == 0).then_some(value)
}

/// Classifies Apple Silicon logical cores into P/E tiers using IODeviceTree `cluster-type` rows.
///
/// Preserves `(Some(p_count), Some(e_count))` whenever `hw.perflevel*` counts add up to
/// `logical`, and assigns per-core kinds only when every logical CPU `0..logical` appears
/// exactly once and matches the `sysctl` P/E counts.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_macos_core_kinds(
    logical: usize,
    p_count: usize,
    e_count: usize,
    clusters: &[(usize, String)],
) -> (Option<usize>, Option<usize>, Vec<CoreKind>) {
    let default_kinds = || vec![CoreKind::Standard; logical];
    if p_count == 0 || e_count == 0 || p_count + e_count != logical {
        return (None, None, default_kinds());
    }
    let mut kinds = default_kinds();
    let mut seen = vec![false; logical];
    let mut seen_p = 0usize;
    let mut seen_e = 0usize;
    for (id, raw_cluster) in clusters {
        if *id >= logical || seen[*id] {
            return (Some(p_count), Some(e_count), default_kinds());
        }
        let kind = match raw_cluster.trim().to_ascii_uppercase().as_str() {
            "P" => {
                seen_p += 1;
                CoreKind::Performance
            }
            "E" => {
                seen_e += 1;
                CoreKind::Efficiency
            }
            _ => return (Some(p_count), Some(e_count), default_kinds()),
        };
        seen[*id] = true;
        kinds[*id] = kind;
    }
    if seen_p == p_count && seen_e == e_count && seen.iter().all(|&s| s) {
        (Some(p_count), Some(e_count), kinds)
    } else {
        (Some(p_count), Some(e_count), default_kinds())
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_core_kinds(logical: usize) -> (Option<usize>, Option<usize>, Vec<CoreKind>) {
    let default_kinds = || (None, None, vec![CoreKind::Standard; logical]);
    let Some(2) = macos_sysctl_u32("hw.nperflevels") else {
        return default_kinds();
    };
    let (Some(p), Some(e)) = (
        macos_sysctl_u32("hw.perflevel0.logicalcpu"),
        macos_sysctl_u32("hw.perflevel1.logicalcpu"),
    ) else {
        return default_kinds();
    };
    let clusters = crate::macos_ffi::get_apple_silicon_cpu_clusters();
    classify_macos_core_kinds(logical, p as usize, e as usize, &clusters)
}

#[cfg(target_os = "linux")]
fn read_sysfs_u64_small(path: &str, buf: &mut [u8; 64]) -> Option<u64> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let n = loop {
        match file.read(buf) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };
    std::str::from_utf8(&buf[..n])
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

#[cfg(target_os = "linux")]
fn read_linux_core_freqs(core_ids: &[usize], scratch_buf: &mut Vec<u8>) -> Vec<Option<u64>> {
    use std::fmt::Write;
    let mut freqs = Vec::with_capacity(core_ids.len());
    let mut path_buf = String::with_capacity(64);
    let mut num_buf = [0u8; 64];
    let mut missing_any = false;
    for &id in core_ids {
        path_buf.clear();
        let _ = write!(
            path_buf,
            "/sys/devices/system/cpu/cpu{id}/cpufreq/scaling_cur_freq"
        );
        let khz = read_sysfs_u64_small(path_buf.as_str(), &mut num_buf).or_else(|| {
            path_buf.clear();
            let _ = write!(
                path_buf,
                "/sys/devices/system/cpu/cpu{id}/cpufreq/cpuinfo_cur_freq"
            );
            read_sysfs_u64_small(path_buf.as_str(), &mut num_buf)
        });
        if let Some(khz) = khz {
            freqs.push(Some(khz / 1000));
        } else {
            missing_any = true;
            freqs.push(None);
        }
    }

    if missing_any
        && crate::live::read_pseudo_file_bytes("/proc/cpuinfo", scratch_buf, 8192).is_ok()
    {
        let cpuinfo = String::from_utf8_lossy(scratch_buf);
        let fallback = parse_proc_cpuinfo_mhz(&cpuinfo);
        for (slot, &id) in freqs.iter_mut().zip(core_ids.iter()) {
            if slot.is_none() {
                if let Ok(pos) = fallback.binary_search_by_key(&id, |(cid, _)| *cid) {
                    *slot = Some(fallback[pos].1);
                }
            }
        }
    }
    freqs
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
struct MachHostPort(libc::mach_port_t);

#[cfg(target_os = "macos")]
#[allow(deprecated)]
impl Drop for MachHostPort {
    fn drop(&mut self) {
        extern "C" {
            fn mach_port_deallocate(
                task: libc::mach_port_t,
                name: libc::mach_port_t,
            ) -> libc::kern_return_t;
        }
        if self.0 != 0 {
            // SAFETY: releases the send right returned by `mach_host_self()`.
            unsafe {
                mach_port_deallocate(libc::mach_task_self(), self.0);
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn sample_mach_cpu_ticks() -> Option<Vec<[u32; 4]>> {
    let mut cpu_count: libc::natural_t = 0;
    let mut info_array: libc::processor_info_array_t = std::ptr::null_mut();
    let mut info_count: libc::mach_msg_type_number_t = 0;
    // SAFETY: `mach_host_self()` returns a send right; `MachHostPort` releases it on drop.
    let host = MachHostPort(unsafe { libc::mach_host_self() });

    // SAFETY: Mach allocates `info_array` on success; we copy out and immediately
    // release it via `vm_deallocate` before returning.
    let kr = unsafe {
        libc::host_processor_info(
            host.0,
            libc::PROCESSOR_CPU_LOAD_INFO,
            &mut cpu_count,
            &mut info_array,
            &mut info_count,
        )
    };
    if kr != 0 || info_array.is_null() {
        return None;
    }

    let expected = (cpu_count as usize).saturating_mul(libc::CPU_STATE_MAX as usize);
    let mut out = Vec::new();
    if info_count as usize >= expected {
        // SAFETY: `info_array` contains at least `info_count` initialized `integer_t` elements.
        let slice = unsafe { std::slice::from_raw_parts(info_array, expected) };
        out.reserve(cpu_count as usize);
        for chunk in slice.as_chunks::<{ libc::CPU_STATE_MAX as usize }>().0 {
            out.push([
                chunk[libc::CPU_STATE_USER as usize] as u32,
                chunk[libc::CPU_STATE_SYSTEM as usize] as u32,
                chunk[libc::CPU_STATE_IDLE as usize] as u32,
                chunk[libc::CPU_STATE_NICE as usize] as u32,
            ]);
        }
    }

    let alloc_size = (info_count as usize).saturating_mul(std::mem::size_of::<libc::integer_t>());
    // SAFETY: releases the exact VM buffer returned by `host_processor_info`.
    unsafe {
        libc::vm_deallocate(
            libc::mach_task_self(),
            info_array as libc::vm_address_t,
            alloc_size,
        );
    }
    (!out.is_empty()).then_some(out)
}

/// Stateful per-subsystem CPU sampler carrying previous counter baselines across ticks.
pub(crate) struct CpuCollector {
    per_core_kind: Vec<CoreKind>,
    #[cfg(target_os = "linux")]
    prev_stat: Option<(ProcStat, std::time::Instant)>,
    #[cfg(target_os = "linux")]
    stat_buf: Vec<u8>,
    #[cfg(target_os = "macos")]
    prev_mach: Option<Vec<[u32; 4]>>,
    #[cfg(target_os = "macos")]
    freq_sampler: Option<crate::macos_ffi::MacCpuFreqSampler>,
    #[cfg(target_os = "windows")]
    prev_win: Option<(Vec<WinCpuPerfInfo>, Option<u32>, std::time::Instant)>,
    #[cfg(not(target_os = "linux"))]
    sys: Option<sysinfo::System>,
}

impl CpuCollector {
    pub(crate) fn new(topology: &CpuTopology) -> Self {
        #[cfg(target_os = "windows")]
        let sys = sysinfo::System::new_with_specifics(
            sysinfo::RefreshKind::nothing()
                .with_cpu(sysinfo::CpuRefreshKind::nothing().with_frequency()),
        )
        .ok();
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let sys = sysinfo::System::new_with_specifics(
            sysinfo::RefreshKind::nothing().with_cpu(
                sysinfo::CpuRefreshKind::nothing()
                    .with_usage()
                    .with_frequency(),
            ),
        )
        .ok();

        Self {
            per_core_kind: topology.per_core_kind.clone(),
            #[cfg(target_os = "linux")]
            prev_stat: None,
            #[cfg(target_os = "linux")]
            stat_buf: Vec::with_capacity(8192),
            #[cfg(target_os = "macos")]
            prev_mach: None,
            #[cfg(target_os = "macos")]
            freq_sampler: crate::macos_ffi::MacCpuFreqSampler::open(),
            #[cfg(target_os = "windows")]
            prev_win: None,
            #[cfg(not(target_os = "linux"))]
            sys,
        }
    }

    pub(crate) fn sample(&mut self) -> CpuSnapshot {
        #[cfg(target_os = "linux")]
        {
            self.sample_linux()
        }
        #[cfg(target_os = "macos")]
        {
            self.sample_macos()
        }
        #[cfg(target_os = "windows")]
        {
            self.sample_windows()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            self.sample_sysinfo()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn core_kind(&self, id: usize) -> CoreKind {
        self.per_core_kind
            .get(id)
            .copied()
            .unwrap_or(CoreKind::Standard)
    }

    #[cfg(target_os = "linux")]
    fn sample_linux(&mut self) -> CpuSnapshot {
        let now = std::time::Instant::now();
        if crate::live::read_pseudo_file_bytes("/proc/stat", &mut self.stat_buf, 8192).is_err() {
            return CpuSnapshot::default();
        }
        let Some(curr) = parse_proc_stat(&String::from_utf8_lossy(&self.stat_buf)) else {
            return CpuSnapshot::default();
        };

        let core_ids: Vec<usize> = curr.cores.iter().map(|(id, _)| *id).collect();
        let freqs = read_linux_core_freqs(&core_ids, &mut self.stat_buf);
        let avg_freq_mhz = average_u64(freqs.iter().copied().flatten());

        let (total, cores, context_switches_per_sec, interrupts_per_sec) =
            if let Some((ref prev, prev_at)) = self.prev_stat {
                let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
                let total = diff_cpu_jiffies(prev.total, curr.total);
                let cores = curr
                    .cores
                    .iter()
                    .zip(freqs.iter().copied())
                    .map(|((id, cj), freq_mhz)| {
                        let usage = prev
                            .cores
                            .binary_search_by_key(id, |(pid, _)| *pid)
                            .ok()
                            .map(|pos| diff_cpu_jiffies(prev.cores[pos].1, *cj))
                            .unwrap_or_else(zero_linux_cpu_usage);
                        CoreSnapshot {
                            id: *id,
                            kind: self.core_kind(*id),
                            usage,
                            freq_mhz,
                        }
                    })
                    .collect();
                let rate = |prev_v: Option<u64>, curr_v: Option<u64>| -> Option<f64> {
                    if !elapsed.is_finite() || elapsed <= 0.0 {
                        return None;
                    }
                    Some(curr_v?.saturating_sub(prev_v?) as f64 / elapsed)
                };
                (
                    total,
                    cores,
                    rate(prev.ctxt, curr.ctxt),
                    rate(prev.intr, curr.intr),
                )
            } else {
                let cores = curr
                    .cores
                    .iter()
                    .zip(freqs.iter().copied())
                    .map(|((id, _), freq_mhz)| CoreSnapshot {
                        id: *id,
                        kind: self.core_kind(*id),
                        usage: zero_linux_cpu_usage(),
                        freq_mhz,
                    })
                    .collect();
                (zero_linux_cpu_usage(), cores, None, None)
            };

        let procs_running = curr.procs_running;
        let procs_blocked = curr.procs_blocked;
        self.prev_stat = Some((curr, now));

        CpuSnapshot {
            total,
            cores,
            avg_freq_mhz,
            context_switches_per_sec,
            interrupts_per_sec,
            procs_running,
            procs_blocked,
        }
    }

    #[cfg(target_os = "macos")]
    fn sample_macos(&mut self) -> CpuSnapshot {
        let freqs: Vec<Option<u64>> = if let Some(ref mut sampler) = self.freq_sampler {
            sampler.sample_core_freqs(&self.per_core_kind)
        } else if let Some(ref mut sys) = self.sys {
            let freq_kind = sysinfo::CpuRefreshKind::nothing().with_frequency();
            sys.refresh_cpu_specifics(freq_kind);
            sys.cpus()
                .iter()
                .map(|c| (c.frequency() > 0).then_some(c.frequency()))
                .collect()
        } else {
            Vec::new()
        };
        let avg_freq_mhz = average_u64(freqs.iter().copied().flatten());

        let Some(curr) = sample_mach_cpu_ticks() else {
            return CpuSnapshot {
                avg_freq_mhz,
                ..CpuSnapshot::default()
            };
        };

        let (total, usages) = if let Some(ref prev) = self.prev_mach {
            diff_mach_cpu_ticks(prev, &curr)
        } else {
            (
                zero_macos_cpu_usage(),
                vec![zero_macos_cpu_usage(); curr.len()],
            )
        };
        let cores = usages
            .into_iter()
            .enumerate()
            .map(|(id, usage)| CoreSnapshot {
                id,
                kind: self.core_kind(id),
                usage,
                freq_mhz: freqs.get(id).copied().flatten(),
            })
            .collect();
        self.prev_mach = Some(curr);

        CpuSnapshot {
            total,
            cores,
            avg_freq_mhz,
            context_switches_per_sec: None,
            interrupts_per_sec: None,
            procs_running: None,
            procs_blocked: None,
        }
    }

    #[cfg(target_os = "windows")]
    fn sample_windows(&mut self) -> CpuSnapshot {
        let freqs: Vec<Option<u64>> = if let Some(ref mut sys) = self.sys {
            sys.refresh_cpu_specifics(sysinfo::CpuRefreshKind::nothing().with_frequency());
            sys.cpus()
                .iter()
                .map(|c| (c.frequency() > 0).then_some(c.frequency()))
                .collect()
        } else {
            Vec::new()
        };
        let hint_cores = self.per_core_kind.len().max(freqs.len());
        let Some(curr) = sample_win_cpu_perf(hint_cores) else {
            return self.sample_sysinfo();
        };
        let now = std::time::Instant::now();
        let curr_cs = sample_win_context_switches();
        let avg_freq_mhz = average_u64(freqs.iter().copied().flatten());

        let (total, usages, interrupts_per_sec, context_switches_per_sec) = match self.prev_win {
            Some((ref prev, prev_cs, prev_at)) if prev.len() == curr.len() => {
                let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
                let (total, usages, intr) = diff_win_cpu_perf(prev, &curr, elapsed);
                let cs = match (prev_cs, curr_cs) {
                    (Some(p), Some(c)) => diff_win_context_switches(p, c, elapsed),
                    _ => None,
                };
                (total, usages, intr, cs)
            }
            _ => (
                zero_windows_cpu_usage(),
                vec![zero_windows_cpu_usage(); curr.len()],
                None,
                None,
            ),
        };
        let cores = usages
            .into_iter()
            .enumerate()
            .map(|(id, usage)| CoreSnapshot {
                id,
                kind: self.core_kind(id),
                usage,
                freq_mhz: freqs.get(id).copied().flatten(),
            })
            .collect();
        self.prev_win = Some((curr, curr_cs, now));

        CpuSnapshot {
            total,
            cores,
            avg_freq_mhz,
            context_switches_per_sec,
            interrupts_per_sec,
            procs_running: None,
            procs_blocked: None,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn sample_sysinfo(&mut self) -> CpuSnapshot {
        let Some(ref mut sys) = self.sys else {
            return CpuSnapshot::default();
        };
        sys.refresh_cpu_specifics(
            sysinfo::CpuRefreshKind::nothing()
                .with_usage()
                .with_frequency(),
        );
        let cpus = sys.cpus();
        let per_core_kind = &self.per_core_kind;
        let mut total_sum = 0.0f32;
        let mut cores = Vec::with_capacity(cpus.len());
        let mut freq_iter = Vec::with_capacity(cpus.len());

        for (id, cpu) in cpus.iter().enumerate() {
            let pct = cpu.usage().clamp(0.0, 100.0);
            total_sum += pct;
            let freq_mhz = (cpu.frequency() > 0).then_some(cpu.frequency());
            if let Some(f) = freq_mhz {
                freq_iter.push(f);
            }
            cores.push(CoreSnapshot {
                id,
                kind: per_core_kind.get(id).copied().unwrap_or(CoreKind::Standard),
                usage: CpuUsage {
                    total_pct: pct,
                    idle_pct: (100.0 - pct).clamp(0.0, 100.0),
                    ..CpuUsage::default()
                },
                freq_mhz,
            });
        }
        let avg_pct = if cpus.is_empty() {
            0.0
        } else {
            (total_sum / cpus.len() as f32).clamp(0.0, 100.0)
        };
        CpuSnapshot {
            total: CpuUsage {
                total_pct: avg_pct,
                idle_pct: (100.0 - avg_pct).clamp(0.0, 100.0),
                ..CpuUsage::default()
            },
            cores,
            avg_freq_mhz: average_u64(freq_iter.into_iter()),
            context_switches_per_sec: None,
            interrupts_per_sec: None,
            procs_running: None,
            procs_blocked: None,
        }
    }
}

fn average_u64(iter: impl Iterator<Item = u64>) -> Option<u64> {
    let mut sum = 0u128;
    let mut count = 0u128;
    for v in iter {
        sum += u128::from(v);
        count += 1;
    }
    (count > 0).then(|| (sum / count) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_stat_reads_10_col_and_7_col_lines() {
        let fixture = "\
cpu  1000 50 300 8000 100 20 10 5 0 0
cpu0 600 20 150 4000 50 10 5
cpu1 400 30 150 4000 50 10 5 5 0 0
intr 987654 12 34
ctxt 12345678
procs_running 3
procs_blocked 1
";
        let stat = parse_proc_stat(fixture).expect("must parse /proc/stat");
        assert_eq!(stat.total.user, 1000);
        assert_eq!(stat.total.steal, 5);
        assert_eq!(stat.cores.len(), 2);
        assert_eq!(stat.cores[0].0, 0);
        assert_eq!(stat.cores[0].1.steal, 0);
        assert_eq!(stat.cores[1].1.steal, 5);
        assert_eq!(stat.intr, Some(987_654));
        assert_eq!(stat.ctxt, Some(12_345_678));
        assert_eq!(stat.procs_running, Some(3));
        assert_eq!(stat.procs_blocked, Some(1));
        assert!(parse_proc_stat("intr 1\n").is_none());
    }

    #[test]
    fn diff_cpu_jiffies_computes_breakdown_and_clamps_resets() {
        let prev = CpuJiffies {
            user: 100,
            nice: 10,
            system: 50,
            idle: 800,
            iowait: 20,
            irq: 5,
            softirq: 10,
            steal: 5,
        };
        let curr = CpuJiffies {
            user: 130,   // +30
            nice: 15,    // +5
            system: 60,  // +10
            idle: 840,   // +40
            iowait: 25,  // +5
            irq: 7,      // +2
            softirq: 13, // +3
            steal: 10,   // +5  => total +100, busy +55
        };
        let usage = diff_cpu_jiffies(prev, curr);
        assert!((usage.total_pct - 55.0).abs() < 0.01);
        assert!((usage.user_pct.unwrap() - 30.0).abs() < 0.01);
        assert!((usage.nice_pct.unwrap() - 5.0).abs() < 0.01);
        assert!((usage.system_pct.unwrap() - 10.0).abs() < 0.01);
        assert!((usage.iowait_pct.unwrap() - 5.0).abs() < 0.01);
        assert!((usage.irq_pct.unwrap() - 2.0).abs() < 0.01);
        assert!((usage.softirq_pct.unwrap() - 3.0).abs() < 0.01);
        assert!((usage.steal_pct.unwrap() - 5.0).abs() < 0.01);
        assert!((usage.idle_pct - 40.0).abs() < 0.01);

        // Zero delta returns zeroed Linux counters preserving key presence.
        assert_eq!(diff_cpu_jiffies(curr, curr), zero_linux_cpu_usage());
        // Counter decrease clamps cleanly without panicking or wrapping.
        assert_eq!(diff_cpu_jiffies(curr, prev), zero_linux_cpu_usage());
    }

    #[test]
    fn classify_linux_core_kinds_handles_asymmetric_hybrid_and_uniform() {
        let policies = vec![(5_200_000, vec![0, 1]), (3_600_000, vec![2, 3, 4, 5, 6, 7])];
        let (p, e, kinds) = classify_linux_core_kinds(8, &policies);
        assert_eq!((p, e), (Some(2), Some(6)));
        assert_eq!(kinds[0], CoreKind::Performance);
        assert_eq!(kinds[1], CoreKind::Performance);
        assert!(kinds[2..].iter().all(|&k| k == CoreKind::Efficiency));

        // Uniform single tier stays Standard.
        let uniform = vec![(4_500_000, vec![0, 1, 2, 3])];
        let (p, e, kinds) = classify_linux_core_kinds(4, &uniform);
        assert_eq!((p, e), (None, None));
        assert!(kinds.iter().all(|&k| k == CoreKind::Standard));

        // Incomplete coverage rejects classification rather than guessing.
        let partial = vec![(5_200_000, vec![0]), (3_600_000, vec![1])];
        let (p, e, kinds) = classify_linux_core_kinds(4, &partial);
        assert_eq!((p, e), (None, None));
        assert!(kinds.iter().all(|&k| k == CoreKind::Standard));
    }

    #[test]
    fn parse_proc_cpuinfo_mhz_extracts_per_core_frequencies() {
        let fixture = "\
processor\t: 0
model name\t: Example CPU
cpu MHz\t\t: 3412.500

processor\t: 1
cpu MHz\t\t: 2100.123
";
        assert_eq!(parse_proc_cpuinfo_mhz(fixture), vec![(0, 3413), (1, 2100)]);
    }

    #[test]
    fn diff_mach_cpu_ticks_computes_aggregate_and_handles_wrap() {
        let prev = vec![[u32::MAX - 9, 10, 100, 0], [50, 20, 30, 10]];
        let curr = vec![[10, 20, 169, 0], [70, 30, 90, 20]];
        // Core 0 deltas: u=20, s=10, i=69, n=0 => total=99 (use clean numbers on core 1: u=20,s=10,i=60,n=10 => total=100)
        let (total, cores) = diff_mach_cpu_ticks(&prev, &curr);
        assert_eq!(cores.len(), 2);
        assert!((cores[0].user_pct.unwrap() - (20.0 / 99.0 * 100.0)).abs() < 0.05);
        assert!(cores[0].system_pct.is_some());
        assert!(cores[0].nice_pct.is_some());
        assert_eq!(cores[0].iowait_pct, None);
        assert_eq!(cores[0].irq_pct, None);
        assert_eq!(cores[0].softirq_pct, None);
        assert_eq!(cores[0].steal_pct, None);
        assert!((cores[1].total_pct - 40.0).abs() < 0.05);
        assert!((cores[1].nice_pct.unwrap() - 10.0).abs() < 0.05);
        assert!(total.total_pct > 30.0 && total.total_pct < 40.0);
        assert_eq!(total.iowait_pct, None);
        assert_eq!(total.irq_pct, None);
        assert_eq!(total.softirq_pct, None);
        assert_eq!(total.steal_pct, None);
        assert_eq!(diff_mach_cpu_ticks(&curr, &curr).0, zero_macos_cpu_usage());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn live_cpu_sample_matches_logical_core_count() {
        let topo = detect_cpu_topology();
        assert!(topo.logical_cores >= 1);
        if let (Some(p), Some(e)) = (topo.p_cores, topo.e_cores) {
            assert_eq!(p + e, topo.logical_cores);
        }
        let mut collector = CpuCollector::new(&topo);
        let s1 = collector.sample();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let s2 = collector.sample();
        assert_eq!(s1.cores.len(), topo.logical_cores);
        assert_eq!(s2.cores.len(), topo.logical_cores);
        assert!((0.0..=100.0).contains(&s2.total.total_pct));
        #[cfg(target_os = "macos")]
        for sample in [&s1, &s2] {
            assert!(sample.total.user_pct.is_some());
            assert!(sample.total.nice_pct.is_some());
            assert!(sample.total.system_pct.is_some());
            assert_eq!(sample.total.iowait_pct, None);
            assert_eq!(sample.total.irq_pct, None);
            assert_eq!(sample.total.softirq_pct, None);
            assert_eq!(sample.total.steal_pct, None);
        }
        #[cfg(target_os = "linux")]
        for sample in [&s1, &s2] {
            assert!(sample.total.user_pct.is_some());
            assert!(sample.total.nice_pct.is_some());
            assert!(sample.total.system_pct.is_some());
            assert!(sample.total.iowait_pct.is_some());
            assert!(sample.total.irq_pct.is_some());
            assert!(sample.total.softirq_pct.is_some());
            assert!(sample.total.steal_pct.is_some());
        }
    }

    #[test]
    fn cpu_usage_serialization_omits_none_fields() {
        let linux_keys = crate::live::tests::serialized_struct_keys(&zero_linux_cpu_usage());
        assert_eq!(
            linux_keys,
            vec![
                "total_pct",
                "user_pct",
                "nice_pct",
                "system_pct",
                "iowait_pct",
                "irq_pct",
                "softirq_pct",
                "steal_pct",
                "idle_pct",
            ]
        );

        let mac_keys = crate::live::tests::serialized_struct_keys(&zero_macos_cpu_usage());
        assert_eq!(
            mac_keys,
            vec![
                "total_pct",
                "user_pct",
                "nice_pct",
                "system_pct",
                "idle_pct"
            ]
        );

        let minimal_keys = crate::live::tests::serialized_struct_keys(&CpuUsage {
            total_pct: 42.0,
            idle_pct: 58.0,
            ..CpuUsage::default()
        });
        assert_eq!(minimal_keys, vec!["total_pct", "idle_pct"]);

        let win_keys = crate::live::tests::serialized_struct_keys(&zero_windows_cpu_usage());
        assert_eq!(
            win_keys,
            vec![
                "total_pct",
                "user_pct",
                "system_pct",
                "irq_pct",
                "softirq_pct",
                "idle_pct",
            ]
        );
    }

    #[test]
    fn win_cpu_perf_info_layout_matches_nt_abi() {
        assert_eq!(std::mem::size_of::<WinCpuPerfInfo>(), 48);
        assert_eq!(std::mem::offset_of!(WinCpuPerfInfo, idle_time), 0);
        assert_eq!(std::mem::offset_of!(WinCpuPerfInfo, kernel_time), 8);
        assert_eq!(std::mem::offset_of!(WinCpuPerfInfo, user_time), 16);
        assert_eq!(std::mem::offset_of!(WinCpuPerfInfo, dpc_time), 24);
        assert_eq!(std::mem::offset_of!(WinCpuPerfInfo, interrupt_time), 32);
        assert_eq!(std::mem::offset_of!(WinCpuPerfInfo, interrupt_count), 40);
    }

    #[test]
    fn diff_win_cpu_perf_computes_breakdown_wraps_and_clamps() {
        let prev = [
            WinCpuPerfInfo {
                idle_time: 1_000,
                kernel_time: 1_500,
                user_time: 500,
                dpc_time: 100,
                interrupt_time: 50,
                interrupt_count: u32::MAX - 9,
                _reserved: 0,
            },
            WinCpuPerfInfo {
                idle_time: 2_000,
                kernel_time: 2_200,
                user_time: 800,
                dpc_time: 20,
                interrupt_time: 10,
                interrupt_count: 100,
                _reserved: 0,
            },
        ];
        let curr = [
            // Core 0: idle +500, kernel +700 => busy_kern +200 (int +20, dpc +30, sys +150), user +300 => total +1000
            WinCpuPerfInfo {
                idle_time: 1_500,
                kernel_time: 2_200,
                user_time: 800,
                dpc_time: 130,
                interrupt_time: 70,
                interrupt_count: 10, // wraps +20
                _reserved: 0,
            },
            // Core 1: skewed DPC/IRQ exceeding busy_kern (+100) clamps cleanly without underflow.
            WinCpuPerfInfo {
                idle_time: 2_900,
                kernel_time: 3_200,
                user_time: 800,
                dpc_time: 100,
                interrupt_time: 80,
                interrupt_count: 130, // +30
                _reserved: 0,
            },
        ];
        let c0 = diff_win_cpu_perf_core(prev[0], curr[0]);
        assert!((c0.idle_pct - 50.0).abs() < 0.01);
        assert!((c0.user_pct.unwrap() - 30.0).abs() < 0.01);
        assert!((c0.system_pct.unwrap() - 15.0).abs() < 0.01);
        assert!((c0.softirq_pct.unwrap() - 3.0).abs() < 0.01);
        assert!((c0.irq_pct.unwrap() - 2.0).abs() < 0.01);
        assert!((c0.total_pct - 50.0).abs() < 0.01);
        assert_eq!(c0.nice_pct, None);
        assert_eq!(c0.iowait_pct, None);
        assert_eq!(c0.steal_pct, None);

        let (total, cores, intr) = diff_win_cpu_perf(&prev, &curr, 0.5);
        assert_eq!(cores.len(), 2);
        // Core 1: idle +900, busy_kern +100 (int +70, dpc +80 clamped to 30, sys 0).
        assert!((cores[1].irq_pct.unwrap() - 7.0).abs() < 0.01);
        assert!((cores[1].softirq_pct.unwrap() - 3.0).abs() < 0.01);
        assert!((cores[1].system_pct.unwrap() - 0.0).abs() < 0.01);
        // Aggregate over total 2000 ticks: idle 1400 (70%), user 300 (15%), sys 150 (7.5%), irq 90 (4.5%), dpc 60 (3.0%).
        assert!((total.idle_pct - 70.0).abs() < 0.01);
        assert!((total.user_pct.unwrap() - 15.0).abs() < 0.01);
        assert!((total.system_pct.unwrap() - 7.5).abs() < 0.01);
        assert!((total.irq_pct.unwrap() - 4.5).abs() < 0.01);
        assert!((total.softirq_pct.unwrap() - 3.0).abs() < 0.01);
        assert_eq!(intr, Some(100.0)); // (20 + 30) / 0.5

        // Zero-delta sample preserves all 4 Windows breakdown keys as Some(0.0).
        let (zero_total, zero_cores, zero_intr) = diff_win_cpu_perf(&curr, &curr, 0.0);
        assert_eq!(zero_total, zero_windows_cpu_usage());
        assert_eq!(zero_cores[0], zero_windows_cpu_usage());
        assert_eq!(zero_intr, None);

        // Context switch u32 wraparound.
        assert_eq!(diff_win_context_switches(u32::MAX - 4, 5, 0.5), Some(20.0));
        assert_eq!(diff_win_context_switches(10, 20, 0.0), None);
    }

    #[test]
    fn classify_macos_core_kinds_maps_single_die_interleaved_and_fallback() {
        // Captured Apple M3 Pro (6E + 6P): logical CPUs 0..6 = E, 6..12 = P.
        let m3_pro: Vec<(usize, String)> = (0..12)
            .map(|i| (i, if i < 6 { "E" } else { "P" }.to_string()))
            .collect();
        let (p, e, kinds) = classify_macos_core_kinds(12, 6, 6, &m3_pro);
        assert_eq!((p, e), (Some(6), Some(6)));
        assert!(kinds[..6].iter().all(|&k| k == CoreKind::Efficiency));
        assert!(kinds[6..].iter().all(|&k| k == CoreKind::Performance));

        // Interleaved multi-die layout.
        let ultra = vec![
            (0, "E".to_string()),
            (1, "P".to_string()),
            (2, "E".to_string()),
            (3, "P".to_string()),
        ];
        let (p, e, kinds) = classify_macos_core_kinds(4, 2, 2, &ultra);
        assert_eq!((p, e), (Some(2), Some(2)));
        assert_eq!(
            kinds,
            vec![
                CoreKind::Efficiency,
                CoreKind::Performance,
                CoreKind::Efficiency,
                CoreKind::Performance,
            ]
        );

        // Missing or incomplete cluster entries preserve counts and stay Standard.
        let (p, e, kinds) = classify_macos_core_kinds(4, 2, 2, &[(0, "E".to_string())]);
        assert_eq!((p, e), (Some(2), Some(2)));
        assert!(kinds.iter().all(|&k| k == CoreKind::Standard));
    }
}
