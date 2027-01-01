// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! CPU model, topology, cache hierarchy, frequency, and usage helpers.

use sysinfo::System;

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
/// machinery measured ~195 ms on Windows 11 x86_64 — paid by every run, including `--short`,
/// which does not display a frequency. Asking only for what a selected field reads
/// drops `System::new_with_specifics` to ~0.5 ms there.
///
/// The plain `cpu` field no longer counts (v0.20.4): its name and core count are read
/// by the concurrent `cpu` probe with [`own_cpu_refresh_kind`] instead, so `sys` loads
/// the CPU list — a ~0.4 ms `/proc/cpuinfo` read on Linux, serial before the scope —
/// only when `cpu-freq` or `cpu-usage` needs it there.
pub(super) fn cpu_refresh_kind(
    want_freq: bool,
    want_usage: bool,
) -> Option<sysinfo::CpuRefreshKind> {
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
pub(crate) fn own_cpu_refresh_kind() -> sysinfo::CpuRefreshKind {
    sysinfo::CpuRefreshKind::nothing()
}

/// Trims leading and trailing whitespace from a CPU brand string, returning `None` if empty.
///
/// x86 `CPUID` brand strings are fixed 48-byte fields often padded with trailing spaces
/// (e.g. `"AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics  "`), which otherwise render extra
/// spaces before `(8C / 16T)`.
pub(crate) fn trim_cpu_brand(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// The CPU name as `cpu` reports it: the first CPU's brand, or `Unknown CPU`.
///
/// On Windows an empty brand falls back to the registry's `ProcessorNameString`: sysinfo
/// reads the brand only through the x86 `CPUID` instruction, so on Windows on ARM it is
/// always empty, and until v0.20.4 the field rendered as `CPU:  (12 cores)`.
pub(crate) fn cpu_brand(cpus: &[sysinfo::Cpu]) -> String {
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
pub(super) fn windows_cpu_name() -> Option<String> {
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
pub(super) fn remaining_wait(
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
pub(super) fn exclude_own_usage(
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
pub(super) fn finish_unix_cpu_usage(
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
pub(super) fn own_cpu_time() -> std::time::Duration {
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
pub(super) fn own_cpu_time() -> std::time::Duration {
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
pub(super) fn combine_own_cpu_ticks(proc_ticks: u64, job_ticks: Option<u64>) -> u64 {
    job_ticks.unwrap_or(proc_ticks)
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
pub(super) fn format_cpu_cache_entries(entries: &[(u32, &str, u64)]) -> Option<String> {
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
pub(super) struct MacosPerfLevelCache {
    pub(super) physical_cpus: u64,
    pub(super) logical_cpus: u64,
    pub(super) l1d_bytes: Option<u64>,
    pub(super) l1i_bytes: Option<u64>,
    pub(super) l2_bytes: Option<u64>,
    pub(super) cpus_per_l2: Option<u64>,
    pub(super) l3_bytes: Option<u64>,
    pub(super) cpus_per_l3: Option<u64>,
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
pub(super) fn format_macos_cpu_cache(levels: &[MacosPerfLevelCache]) -> Option<String> {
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

/// Parsed summary of Linux `/proc/cpuinfo`, including optional SMT core-group representatives
/// so `detect_hybrid_cores_with_groups` only reads one `cpufreq` policy per physical core.
#[cfg(any(target_os = "linux", test))]
pub(super) struct LinuxCpuinfo {
    pub(super) brand: Option<String>,
    pub(super) logical: usize,
    pub(super) physical: Option<usize>,
    /// `(representative_cpu_id, thread_count)` pairs when every logical CPU had valid
    /// `processor`, `core id`, and `physical id` fields.
    pub(super) core_groups: Option<Vec<(usize, usize)>>,
}

/// Reads Linux `/proc/cpuinfo` into a pre-sized buffer to avoid `std::fs::read_to_string`'s
/// 32-byte doubling ramp on `st_size == 0` procfs pseudo-files.
#[cfg(target_os = "linux")]
pub(super) fn read_linux_cpuinfo() -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open("/proc/cpuinfo").ok()?;
    let mut buf = String::with_capacity(64 * 1024);
    file.read_to_string(&mut buf).ok()?;
    Some(buf)
}

/// Parses Linux `/proc/cpuinfo` in a single pass with zero per-CPU string allocations,
/// returning brand, logical count, physical count, and optional SMT core-group representatives.
///
/// Matches `sysinfo`'s `get_physical_core_count()` logic (`(core_id, physical_id)` pairs,
/// falling back to per-`processor` entries when `core id` / `physical id` are absent).
/// Leaves `brand` as `None` when ARM `CPU implementer` + `CPU part` IDs are present so callers
/// still defer to `sysinfo`'s ARM part-number lookup table.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_linux_cpuinfo_detailed(content: &str) -> Option<LinuxCpuinfo> {
    use std::collections::{HashMap, HashSet};

    let mut logical = 0usize;
    let mut seen_first_proc = false;
    let mut in_first_proc = false;
    let mut first_model_name: Option<String> = None;
    let mut first_has_impl = false;
    let mut first_has_part = false;

    let mut hw_groups: HashMap<(&str, &str), usize> = HashMap::new();
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut fallback_set: HashSet<&str> = HashSet::new();
    let mut all_have_hw_ids = true;

    struct ProcEntry<'a> {
        id: &'a str,
        num: Option<usize>,
        core: &'a str,
        phys: &'a str,
    }

    let mut cur = ProcEntry {
        id: "",
        num: None,
        core: "",
        phys: "",
    };

    fn flush_core<'a>(
        hw: &mut HashMap<(&'a str, &'a str), usize>,
        grp: &mut Vec<(usize, usize)>,
        fb: &mut HashSet<&'a str>,
        all_hw: &mut bool,
        cur: &mut ProcEntry<'a>,
    ) {
        if !cur.core.is_empty() && !cur.phys.is_empty() {
            if let Some(&idx) = hw.get(&(cur.core, cur.phys)) {
                grp[idx].1 += 1;
                if cur.num.is_none() {
                    *all_hw = false;
                }
            } else {
                let idx = grp.len();
                hw.insert((cur.core, cur.phys), idx);
                if let Some(num) = cur.num {
                    grp.push((num, 1));
                } else {
                    *all_hw = false;
                    grp.push((0, 1));
                }
            }
        } else if !cur.id.is_empty() {
            *all_hw = false;
            fb.insert(cur.id);
        }
        cur.core = "";
        cur.phys = "";
        cur.id = "";
        cur.num = None;
    }

    for line in content.lines() {
        if line.is_empty() {
            flush_core(
                &mut hw_groups,
                &mut groups,
                &mut fallback_set,
                &mut all_have_hw_ids,
                &mut cur,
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
                cur.id = val;
                if let Ok(num) = val.parse::<usize>() {
                    cur.num = Some(num);
                    logical += 1;
                    if !seen_first_proc {
                        seen_first_proc = true;
                        in_first_proc = true;
                    } else {
                        in_first_proc = false;
                    }
                } else {
                    cur.num = None;
                }
            }
            "core id" => cur.core = val,
            "physical id" => cur.phys = val,
            "model name" if in_first_proc && first_model_name.is_none() => {
                first_model_name = trim_cpu_brand(val);
            }
            "CPU implementer" if in_first_proc => first_has_impl = true,
            "CPU part" if in_first_proc => first_has_part = true,
            _ => {}
        }
    }
    flush_core(
        &mut hw_groups,
        &mut groups,
        &mut fallback_set,
        &mut all_have_hw_ids,
        &mut cur,
    );

    if logical == 0 {
        return None;
    }

    let brand = if first_has_impl && first_has_part {
        None
    } else {
        first_model_name
    };
    let phys_count = hw_groups.len() + fallback_set.len();
    let physical = (phys_count > 0).then_some(phys_count);
    let core_groups = (all_have_hw_ids && !groups.is_empty()).then_some(groups);
    Some(LinuxCpuinfo {
        brand,
        logical,
        physical,
        core_groups,
    })
}

/// Parses Linux `/proc/cpuinfo` in a single pass, returning
/// `(brand_override, logical_cpus, physical_cores)`.
#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
pub(super) fn parse_linux_cpuinfo(content: &str) -> Option<(Option<String>, usize, Option<usize>)> {
    let ci = parse_linux_cpuinfo_detailed(content)?;
    Some((ci.brand, ci.logical, ci.physical))
}

/// Parses a Linux sysfs cache `size` string (e.g. `"32K"`, `"16M"`, `"1280K"`) into KiB.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn parse_sysfs_cache_size_kb(size_raw: &str) -> Option<u64> {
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
pub(super) fn parse_cpu_list_range(list: &str) -> Vec<u32> {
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
pub(super) fn cpu_cache_in(cpu_root: &std::path::Path) -> Option<String> {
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
pub(super) fn parse_windows_cache_records(buf: &[u8]) -> Option<String> {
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
pub(super) fn parse_windows_processor_cores(buf: &[u8]) -> (usize, Option<usize>, Option<String>) {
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
pub(super) fn parse_windows_processor_core_classes(buf: &[u8], logical: usize) -> Option<String> {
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
pub(super) fn windows_physical_and_hybrid_cores(logical: usize) -> (Option<usize>, Option<String>) {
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
pub(super) fn windows_freq_range_khz(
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
pub(super) fn hybrid_cores(logical: usize) -> Option<String> {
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
pub(super) fn format_cpu_cores_plain(logical: usize, physical: Option<usize>) -> String {
    match physical {
        Some(p) if p < logical => format!("{}C / {}T", p, logical),
        _ => format!("{} cores", logical),
    }
}

/// Reads a short sysfs CPU list file (such as `cpu_core/cpus`) into a small stack buffer until
/// EOF, falling back to a full read only if the file reaches the stack buffer size.
#[cfg(any(target_os = "linux", test))]
fn read_cpu_list_file(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 256];
    let mut len = 0usize;
    while len < buf.len() {
        match file.read(&mut buf[len..]) {
            Ok(0) => return std::str::from_utf8(&buf[..len]).ok().map(str::to_string),
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let mut full = Vec::with_capacity(512);
    full.extend_from_slice(&buf[..len]);
    file.read_to_end(&mut full).ok()?;
    String::from_utf8(full).ok()
}

/// Fast-path Intel hybrid P/E detection from `/sys/devices/cpu_core/cpus` and
/// `/sys/devices/cpu_atom/cpus` (2 reads instead of scanning every `cpufreq/policy*`).
///
/// Uses the kernel's authoritative Intel hybrid PMU split directly rather than inferring two
/// `cpufreq` frequency tiers, improving P/E detection on Turbo Boost Max 3.0 favored-core CPUs,
/// Meteor Lake (where LP E-cores are listed under `cpu_atom`), and hybrid hosts without `cpufreq`.
/// Returns `None` on non-hybrid Intel, AMD, ARM, missing/malformed lists, overlapping IDs,
/// or topologies whose `cpu_core` + `cpu_atom` counts do not sum to `logical`, so callers fall
/// back to `cpufreq` scanning.
#[cfg(any(target_os = "linux", test))]
pub(super) fn hybrid_cores_from_intel_pmu(
    devices_root: &std::path::Path,
    logical: usize,
) -> Option<String> {
    let p_raw = read_cpu_list_file(&devices_root.join("cpu_core/cpus"))?;
    let e_raw = read_cpu_list_file(&devices_root.join("cpu_atom/cpus"))?;
    let p_cpus = parse_cpu_list_range(&p_raw);
    let e_cpus = parse_cpu_list_range(&e_raw);
    if p_cpus.is_empty() || e_cpus.is_empty() {
        return None;
    }
    if p_cpus.len().saturating_add(e_cpus.len()) != logical {
        return None;
    }
    let mut seen = std::collections::HashSet::with_capacity(logical);
    for &cpu in p_cpus.iter().chain(e_cpus.iter()) {
        if !seen.insert(cpu) {
            return None;
        }
    }
    Some(format!(
        "{}P + {}E / {}T",
        p_cpus.len(),
        e_cpus.len(),
        logical
    ))
}

#[cfg(target_os = "linux")]
fn open_dir_fd(path: &std::path::Path) -> Option<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c_path` is a valid NUL-terminated path; `fd >= 0` is wrapped immediately in
    // `OwnedFd` so it is closed exactly once on drop.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        None
    } else {
        // SAFETY: `fd >= 0` is a freshly opened descriptor uniquely owned here.
        Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(target_os = "linux")]
fn read_at_small(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    rel: &std::ffi::CStr,
    buf: &mut [u8],
) -> Option<usize> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: `dir_fd` is a valid open directory descriptor and `rel` is NUL-terminated.
    let raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            rel.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw >= 0` is uniquely owned and closed on drop.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    loop {
        // SAFETY: `fd` is open for reading and `buf` is valid writable storage.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        return Some(n as usize);
    }
}

#[cfg(target_os = "linux")]
fn read_at_to_string(dir_fd: std::os::fd::BorrowedFd<'_>, rel: &std::ffi::CStr) -> Option<String> {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: `dir_fd` is a valid open directory descriptor and `rel` is NUL-terminated.
    let raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            rel.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw >= 0` is uniquely owned and transferred into `File`.
    let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
    let mut s = String::with_capacity(64);
    file.read_to_string(&mut s).ok()?;
    Some(s)
}

#[cfg(target_os = "linux")]
fn parse_ascii_u64_trimmed(bytes: &[u8]) -> Option<u64> {
    let trimmed = bytes.trim_ascii();
    if trimmed.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in trimmed {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

#[cfg(target_os = "linux")]
fn format_rel_cstr<'a>(
    stack_buf: &'a mut [u8; 64],
    name: &str,
    suffix: &str,
) -> Option<std::borrow::Cow<'a, std::ffi::CStr>> {
    let total = name.len().checked_add(suffix.len())?.checked_add(1)?;
    if total <= stack_buf.len() {
        let nb = name.as_bytes();
        let sb = suffix.as_bytes();
        stack_buf[..nb.len()].copy_from_slice(nb);
        stack_buf[nb.len()..nb.len() + sb.len()].copy_from_slice(sb);
        stack_buf[total - 1] = 0;
        let cstr = std::ffi::CStr::from_bytes_with_nul(&stack_buf[..total]).ok()?;
        Some(std::borrow::Cow::Borrowed(cstr))
    } else {
        let mut s = String::with_capacity(total - 1);
        s.push_str(name);
        s.push_str(suffix);
        std::ffi::CString::new(s).ok().map(std::borrow::Cow::Owned)
    }
}

/// On Linux, detects hybrid topology (P-cores + E-cores) via Intel PMU `cpu_core`/`cpu_atom`
/// lists first, falling back to `cpufreq` maximum frequency grouping using `core_groups` to
/// sample only one logical CPU per physical core on SMT systems.
#[cfg(target_os = "linux")]
pub(super) fn detect_hybrid_cores_with_groups(
    logical: usize,
    core_groups: Option<&[(usize, usize)]>,
) -> Option<String> {
    if let Some(label) = hybrid_cores_from_intel_pmu(std::path::Path::new("/sys/devices"), logical)
    {
        return Some(label);
    }
    hybrid_cores_in_with_groups(
        std::path::Path::new("/sys/devices/system/cpu/cpufreq"),
        logical,
        core_groups,
    )
}

/// On Linux, detects hybrid topology (P-cores + E-cores) by checking Intel PMU lists first and
/// then grouping CPUs by their maximum cpufreq frequency. Returns `None` if not hybrid or
/// unavailable.
#[cfg(target_os = "linux")]
pub(super) fn detect_hybrid_cores(logical: usize) -> Option<String> {
    detect_hybrid_cores_with_groups(logical, None)
}

/// The reading half of [`detect_hybrid_cores_with_groups`], against any cpufreq directory so
/// tests can use a fixture tree.
///
/// Avoids unnecessary sysfs work on high-core-count machines:
/// - On Linux with SMT `core_groups` and contiguous per-CPU policies `0..logical`, reads only
///   one representative `policy<cpu>/cpuinfo_max_freq` per physical core (halving reads).
/// - Uses `openat` + stack buffers on Linux to eliminate per-policy `PathBuf`/`String` allocs.
/// - Only exactly two frequency tiers mean hybrid, so the scan stops at a third.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn hybrid_cores_in_with_groups(
    cpufreq: &std::path::Path,
    logical: usize,
    core_groups: Option<&[(usize, usize)]>,
) -> Option<String> {
    use std::collections::HashMap;
    use std::fs;

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;

        let dir_fd = open_dir_fd(cpufreq)?;
        let mut policy_names: Vec<String> = Vec::new();
        for entry in fs::read_dir(cpufreq).ok()?.flatten() {
            let is_dir = entry
                .file_type()
                .ok()
                .map(|t| {
                    if t.is_symlink() {
                        entry.path().is_dir()
                    } else {
                        t.is_dir()
                    }
                })
                .unwrap_or(false);
            if is_dir {
                if let Ok(name) = entry.file_name().into_string() {
                    policy_names.push(name);
                }
            }
        }
        let one_cpu_each = policy_names.len() == logical;

        let mut freq_to_count: HashMap<u64, usize> = HashMap::new();
        let mut total_accounted = 0usize;
        let mut rel_buf = [0u8; 64];
        let mut data_buf = [0u8; 64];

        // SMT fast path: when every `policy0..policy{logical-1}` exists and `core_groups`
        // covers all logical threads in fewer groups than `logical`, read only one
        // representative CPU per physical core.
        if one_cpu_each {
            if let Some(groups) = core_groups {
                if groups.len() < logical
                    && groups.iter().map(|&(_, cnt)| cnt).sum::<usize>() == logical
                {
                    let mut present = vec![false; logical];
                    for name in &policy_names {
                        if let Some(idx) = name
                            .strip_prefix("policy")
                            .and_then(|s| s.parse::<usize>().ok())
                        {
                            if idx < logical {
                                present[idx] = true;
                            }
                        }
                    }
                    if present.iter().all(|&b| b) {
                        for &(rep_cpu, thread_count) in groups {
                            use std::io::Write;
                            let mut cursor = std::io::Cursor::new(&mut rel_buf[..]);
                            write!(cursor, "policy{rep_cpu}/cpuinfo_max_freq\0").ok()?;
                            let len = cursor.position() as usize;
                            let rel = std::ffi::CStr::from_bytes_with_nul(&rel_buf[..len]).ok()?;
                            let n = read_at_small(dir_fd.as_fd(), rel, &mut data_buf)?;
                            let max_freq = parse_ascii_u64_trimmed(&data_buf[..n])?;
                            *freq_to_count.entry(max_freq).or_insert(0) += thread_count;
                            total_accounted += thread_count;
                            if freq_to_count.len() > 2 {
                                return None;
                            }
                        }
                        return hybrid_label(&freq_to_count, total_accounted, logical);
                    }
                }
            }
        }

        for name in &policy_names {
            let max_rel = format_rel_cstr(&mut rel_buf, name, "/cpuinfo_max_freq")?;
            let n = read_at_small(dir_fd.as_fd(), &max_rel, &mut data_buf)?;
            let max_freq = parse_ascii_u64_trimmed(&data_buf[..n])?;
            let count = if one_cpu_each {
                1
            } else {
                let aff_rel = format_rel_cstr(&mut rel_buf, name, "/affected_cpus")?;
                read_at_to_string(dir_fd.as_fd(), &aff_rel)?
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

    #[cfg(not(target_os = "linux"))]
    {
        let _ = core_groups;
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
}

/// The reading half of [`detect_hybrid_cores`], against any cpufreq directory so tests can
/// use a fixture tree.
#[cfg(test)]
pub(super) fn hybrid_cores_in(cpufreq: &std::path::Path, logical: usize) -> Option<String> {
    hybrid_cores_in_with_groups(cpufreq, logical, None)
}

/// `"NP + ME / KT"` when exactly two frequency tiers account for every logical CPU; the
/// higher tier is the performance cores.
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
pub(super) fn hybrid_label(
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
pub(super) fn detect_macos_hybrid_cores(logical: usize) -> Option<String> {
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
/// - macOS: minimum and maximum frequencies across Apple Silicon `pmgr` E/P DVFS tables.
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
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::get_apple_silicon_cpu_freq_range_khz()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        None
    }
}

/// Windows CPU-usage sampling via `GetSystemTimes`, `GetProcessTimes`, and Job Object
/// accounting (`kernel32`, default-linked).
///
/// Replaces the per-run 200 ms sleep sysinfo needs for a usage delta: two samples are
/// diffed across the existing concurrent-probe window instead, so no sleep is added, and
/// retch's own process + child-process CPU time is subtracted via [`own_cpu_time`].
#[cfg(target_os = "windows")]
pub(super) mod win_cpu {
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
