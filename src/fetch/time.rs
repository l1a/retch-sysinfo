// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Local timestamp formatting, boot time conversion, and top-process formatting helpers.

#[cfg(target_os = "windows")]
use super::cpu::win_cpu;

/// Converts a proleptic Gregorian civil date-time to seconds since `1970-01-01T00:00:00`
/// using Howard Hinnant's `days_from_civil` formula.
///
/// Used purely to recover the UTC offset `local_secs - utc_epoch_secs` from the OS's
/// local-time breakdown without pulling in a full date-time crate.
#[cfg(any(unix, target_os = "windows", test))]
pub(super) fn civil_to_epoch_secs(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec.min(59)))
}

/// Local calendar breakdown paired with the original Unix epoch seconds.
pub(super) struct LocalCivilTime {
    epoch_secs: i64,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
}

/// Formats a UTC `epoch_secs` and its local civil breakdown using configurable date-time
/// (`"T"` or `" "`) and timezone-offset (`""` or `" "`) separators, returning `None` if fields
/// are out of range or the derived UTC offset exceeds ±24 hours.
pub(super) fn format_local_offset_timestamp(
    t: LocalCivilTime,
    date_time_sep: &str,
    offset_sep: &str,
) -> Option<String> {
    if !(0..=9999).contains(&t.year) {
        return None;
    }
    let clamped_sec = t.sec.min(59);
    let local_secs = civil_to_epoch_secs(t.year, t.month, t.day, t.hour, t.min, clamped_sec)?;
    let offset_secs = local_secs.checked_sub(t.epoch_secs)?;
    if offset_secs.abs() >= 86_400 {
        return None;
    }
    let sign = if offset_secs >= 0 { '+' } else { '-' };
    let abs_off = offset_secs.unsigned_abs();
    let off_hours = abs_off / 3_600;
    let off_mins = (abs_off / 60) % 60;
    Some(format!(
        "{:04}-{:02}-{:02}{date_time_sep}{:02}:{:02}:{clamped_sec:02}{offset_sep}{sign}{off_hours:02}:{off_mins:02}",
        t.year, t.month, t.day, t.hour, t.min
    ))
}

/// Formats a UTC `epoch_secs` and its local civil breakdown as ISO 8601
/// (`YYYY-MM-DDTHH:MM:SS±HH:MM`), returning `None` if fields are out of range or the derived
/// UTC offset exceeds ±24 hours.
#[cfg(test)]
pub(super) fn format_local_iso8601(
    epoch_secs: i64,
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<String> {
    format_local_offset_timestamp(
        LocalCivilTime {
            epoch_secs,
            year,
            month,
            day,
            hour,
            min,
            sec,
        },
        "T",
        "",
    )
}

/// Resolves local calendar components for `unix_secs` using the OS time zone database
/// (`localtime_r` on Unix, `SystemTimeToTzSpecificLocalTime` on Windows).
pub(super) fn local_time_parts(unix_secs: u64) -> Option<LocalCivilTime> {
    #[cfg(unix)]
    {
        let epoch_secs = i64::try_from(unix_secs).ok()?;
        let t = libc::time_t::try_from(unix_secs).ok()?;
        // SAFETY: `libc::tm` is a C struct of integers and pointers for which an all-zero
        // bit pattern is valid prior to `localtime_r` initializing every field.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: `t` is a valid `time_t` value and `tm` is a writable `libc::tm` struct.
        let res = unsafe { libc::localtime_r(&t, &mut tm) };
        if res.is_null() {
            return None;
        }
        let year = tm.tm_year.checked_add(1900)?;
        let month = u32::try_from(tm.tm_mon.checked_add(1)?).ok()?;
        let day = u32::try_from(tm.tm_mday).ok()?;
        let hour = u32::try_from(tm.tm_hour).ok()?;
        let min = u32::try_from(tm.tm_min).ok()?;
        let sec = u32::try_from(tm.tm_sec).ok()?;
        Some(LocalCivilTime {
            epoch_secs,
            year,
            month,
            day,
            hour,
            min,
            sec,
        })
    }
    #[cfg(target_os = "windows")]
    {
        let epoch_secs = i64::try_from(unix_secs).ok()?;
        let st = win_cpu::unix_secs_to_local_system_time(unix_secs)?;
        Some(LocalCivilTime {
            epoch_secs,
            year: i32::from(st.w_year),
            month: u32::from(st.w_month),
            day: u32::from(st.w_day),
            hour: u32::from(st.w_hour),
            min: u32::from(st.w_minute),
            sec: u32::from(st.w_second),
        })
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = unix_secs;
        None
    }
}

/// Converts a Unix epoch `boot_timestamp` into an ISO 8601 local timestamp.
pub(super) fn format_boot_time_opt(boot_timestamp: u64) -> Option<String> {
    format_local_offset_timestamp(local_time_parts(boot_timestamp)?, "T", "")
}

/// Formats `unix_secs` as local date and time (`YYYY-MM-DD HH:MM:SS ±HH:MM`).
pub(super) fn format_local_datetime(unix_secs: u64) -> Option<String> {
    format_local_offset_timestamp(local_time_parts(unix_secs)?, " ", " ")
}

/// Formats process resident memory in binary IEC units (`GiB`, `MiB`, `KiB`, `B`).
pub(super) fn format_process_memory(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Sorts `(name, pid, cpu_percent, memory_bytes)` descending by CPU then memory (tie-breaking
/// ascending by PID) and formats the top `limit` entries.
pub(super) fn format_top_processes(
    entries: &[(String, u32, f32, u64)],
    limit: usize,
) -> Vec<String> {
    let mut ranked: Vec<&(String, u32, f32, u64)> = entries.iter().collect();
    ranked.sort_by(|a, b| {
        b.2.total_cmp(&a.2)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.1.cmp(&b.1))
    });
    ranked
        .into_iter()
        .take(limit)
        .map(|(name, pid, cpu, mem)| {
            let clean_cpu = if cpu.is_finite() { cpu.max(0.0) } else { 0.0 };
            format!(
                "{name} ({pid}) - {clean_cpu:.1}% CPU, {}",
                format_process_memory(*mem)
            )
        })
        .collect()
}

/// Formats a Unix epoch `boot_timestamp` as local ISO 8601 (`YYYY-MM-DDTHH:MM:SS±HH:MM`),
/// falling back to the raw decimal timestamp if conversion fails.
pub(super) fn format_boot_time(boot_timestamp: u64) -> String {
    format_boot_time_opt(boot_timestamp).unwrap_or_else(|| boot_timestamp.to_string())
}
