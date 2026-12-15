// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Cross-platform live process table enumeration and PID-reuse-safe signaling.

use std::fmt;
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Normalized execution state reported for a running process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProcessState {
    /// Actively running or runnable on a CPU core.
    Running,
    /// Interruptible sleep waiting on an event.
    Sleeping,
    /// Uninterruptible sleep waiting on disk or kernel I/O.
    DiskSleep,
    /// Suspended by a job-control signal or debugger trace.
    Stopped,
    /// Exited process awaiting parent `wait(2)` reaping.
    Zombie,
    /// Idle kernel thread or nascent process.
    Idle,
    /// Terminating or dead process.
    Dead,
    /// Any platform-specific or unrecognized state.
    #[default]
    Other,
}

/// Live per-process resource, identity, and scheduling snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProcessSnapshot {
    /// Process identifier (`PID`).
    pub pid: u32,
    /// Parent process identifier (`PPID`).
    pub ppid: u32,
    /// Numeric owner user ID on Unix platforms, when available.
    pub uid: Option<u32>,
    /// Resolved owner account name (or numeric UID fallback on Unix).
    pub user: String,
    /// Short executable or kernel `comm` name.
    pub name: String,
    /// Full command line or executable path, when readable.
    pub cmdline: String,
    /// Current execution state.
    pub state: ProcessState,
    /// CPU utilization percentage where `100.0` equals one fully utilized logical core.
    pub cpu_pct: f32,
    /// Resident set size (physical RAM) in bytes.
    pub mem_rss_bytes: u64,
    /// Virtual address space size in bytes.
    pub mem_virt_bytes: u64,
    /// Share of total physical RAM in percent (`0.0..=100.0`).
    pub mem_pct: f32,
    /// Storage read throughput in bytes per second, when readable.
    pub disk_read_bytes_per_sec: Option<f64>,
    /// Storage write throughput in bytes per second, when readable.
    pub disk_write_bytes_per_sec: Option<f64>,
    /// Number of threads belonging to the process.
    pub threads: u32,
    /// Scheduling nice value on Unix platforms, when reported.
    pub nice: Option<i32>,
    /// Elapsed wall-clock lifetime of the process in seconds.
    pub uptime_secs: u64,
    /// OS-specific start-time identity used to guard against PID reuse in [`send_process_signal`].
    pub start_id: u64,
}

/// Signals supported by [`send_process_signal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProcessSignal {
    /// Graceful termination request (`SIGTERM`; `TerminateProcess` on Windows).
    Terminate,
    /// Immediate forced termination (`SIGKILL`; `TerminateProcess` on Windows).
    Kill,
    /// Terminal interrupt (`SIGINT`, Unix only).
    Interrupt,
    /// Hangup / configuration reload (`SIGHUP`, Unix only).
    Hangup,
    /// Stop / suspend execution (`SIGSTOP`, Unix only).
    Stop,
    /// Continue / resume execution (`SIGCONT`, Unix only).
    Continue,
}

/// Errors returned by [`send_process_signal`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignalError {
    /// No running process matched the specified PID.
    NotFound,
    /// The caller lacks permission to inspect or signal the target process.
    PermissionDenied,
    /// The target PID now refers to a different process instance than `expected_start_id`.
    PidReused,
    /// The requested signal is not supported on this operating system.
    UnsupportedSignal,
    /// Underlying OS error code.
    OsError(i32),
}

impl fmt::Display for SignalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "process not found"),
            Self::PermissionDenied => write!(f, "permission denied"),
            Self::PidReused => write!(f, "target PID was reused by a different process"),
            Self::UnsupportedSignal => write!(f, "signal is not supported on this platform"),
            Self::OsError(code) => write!(f, "OS error {code}"),
        }
    }
}

impl std::error::Error for SignalError {}

/// Sends `signal` to `pid` only if its OS start-time identity matches `expected_start_id`.
///
/// On Linux this opens a `pidfd` (`SYS_pidfd_open`), verifies `/proc/{pid}/stat`'s `starttime`
/// against `expected_start_id`, and delivers the signal via `SYS_pidfd_send_signal` (falling
/// back to `kill(2)` only when the kernel returns `ENOSYS`). On macOS it verifies the start
/// timestamp via `PROC_PIDTBSDINFO` before calling `kill(2)`. On Windows it opens the process
/// handle, verifies `GetProcessTimes`, and calls `TerminateProcess` for `Terminate`/`Kill`.
pub fn send_process_signal(
    pid: u32,
    expected_start_id: u64,
    signal: ProcessSignal,
) -> Result<(), SignalError> {
    #[cfg(target_os = "linux")]
    {
        send_signal_linux(pid, expected_start_id, signal)
    }
    #[cfg(target_os = "macos")]
    {
        send_signal_macos(pid, expected_start_id, signal)
    }
    #[cfg(target_os = "windows")]
    {
        send_signal_windows(pid, expected_start_id, signal)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (pid, expected_start_id, signal);
        Err(SignalError::UnsupportedSignal)
    }
}

#[cfg(unix)]
fn is_valid_unix_pid(pid: u32) -> bool {
    pid > 0 && pid <= i32::MAX as u32
}

#[cfg(unix)]
fn map_unix_signal(signal: ProcessSignal) -> libc::c_int {
    match signal {
        ProcessSignal::Terminate => libc::SIGTERM,
        ProcessSignal::Kill => libc::SIGKILL,
        ProcessSignal::Interrupt => libc::SIGINT,
        ProcessSignal::Hangup => libc::SIGHUP,
        ProcessSignal::Stop => libc::SIGSTOP,
        ProcessSignal::Continue => libc::SIGCONT,
    }
}

#[cfg(unix)]
fn map_unix_errno(errno: i32) -> SignalError {
    match errno {
        libc::ESRCH => SignalError::NotFound,
        libc::EPERM => SignalError::PermissionDenied,
        other => SignalError::OsError(other),
    }
}

#[cfg(target_os = "linux")]
struct OwnedFd(libc::c_int);

#[cfg(target_os = "linux")]
impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `OwnedFd` exclusively owns this valid file descriptor.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn send_signal_linux(
    pid: u32,
    expected_start_id: u64,
    signal: ProcessSignal,
) -> Result<(), SignalError> {
    // Reject PID 0 and > i32::MAX so `kill(0)` / `kill(-1)` can never fire.
    if !is_valid_unix_pid(pid) {
        return Err(SignalError::NotFound);
    }
    let sig = map_unix_signal(signal);
    // SAFETY: `SYS_pidfd_open(pid, 0)` takes a plain integer PID and flags = 0.
    let raw_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_int, 0u32) };
    if raw_fd >= 0 {
        let fd = OwnedFd(raw_fd as libc::c_int);
        let actual_start = read_linux_proc_starttime(pid).ok_or(SignalError::NotFound)?;
        if actual_start != expected_start_id {
            return Err(SignalError::PidReused);
        }
        // SAFETY: `fd.0` is an open pidfd, `info` is null, and `flags` is 0.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.0,
                sig,
                std::ptr::null::<libc::c_void>(),
                0u32,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        return Err(map_unix_errno(err));
    }

    let open_err = std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EINVAL);
    if open_err != libc::ENOSYS {
        return Err(map_unix_errno(open_err));
    }

    // Fallback for pre-5.3 kernels without pidfd_open.
    let actual_start = read_linux_proc_starttime(pid).ok_or(SignalError::NotFound)?;
    if actual_start != expected_start_id {
        return Err(SignalError::PidReused);
    }
    // SAFETY: `pid` is verified in `1..=i32::MAX` above.
    if unsafe { libc::kill(pid as libc::pid_t, sig) } == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        Err(map_unix_errno(err))
    }
}

#[cfg(target_os = "macos")]
fn send_signal_macos(
    pid: u32,
    expected_start_id: u64,
    signal: ProcessSignal,
) -> Result<(), SignalError> {
    if !is_valid_unix_pid(pid) {
        return Err(SignalError::NotFound);
    }
    let sig = map_unix_signal(signal);
    match crate::macos_ffi::get_proc_start_id(pid as i32) {
        Some(actual) if actual != expected_start_id => return Err(SignalError::PidReused),
        Some(_) => {}
        None => {
            // Distinguish EPERM (process exists but uninspectable) from ESRCH.
            // SAFETY: `pid` is in `1..=i32::MAX` and signal 0 performs only permission checks.
            if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ESRCH);
                return Err(map_unix_errno(err));
            }
            return Err(SignalError::PermissionDenied);
        }
    }
    // SAFETY: `pid` is verified in `1..=i32::MAX` above.
    if unsafe { libc::kill(pid as libc::pid_t, sig) } == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        Err(map_unix_errno(err))
    }
}

#[cfg(target_os = "windows")]
mod win_proc {
    use super::{ProcessSignal, SignalError};
    use std::ffi::c_void;

    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn TerminateProcess(process: *mut c_void, exit_code: u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    struct OwnedHandle(*mut c_void);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `OwnedHandle` exclusively owns the valid process handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(super) fn query_start_id(pid: u32) -> Option<u64> {
        if pid == 0 {
            return None;
        }
        // SAFETY: querying creation time requires only `PROCESS_QUERY_LIMITED_INFORMATION`.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle(raw);
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: all four `FileTime` pointers are valid writable stack structs.
        let ok =
            unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) };
        if ok == 0 {
            return None;
        }
        Some((u64::from(creation.high) << 32) | u64::from(creation.low))
    }

    fn map_win_err(code: u32) -> SignalError {
        match code {
            ERROR_ACCESS_DENIED => SignalError::PermissionDenied,
            ERROR_INVALID_PARAMETER => SignalError::NotFound,
            other => SignalError::OsError(other as i32),
        }
    }

    pub(super) fn send_signal(
        pid: u32,
        expected_start_id: u64,
        signal: ProcessSignal,
    ) -> Result<(), SignalError> {
        if !matches!(signal, ProcessSignal::Terminate | ProcessSignal::Kill) {
            return Err(SignalError::UnsupportedSignal);
        }
        if pid == 0 {
            return Err(SignalError::NotFound);
        }
        // SAFETY: plain Win32 call returning NULL on failure.
        let raw = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if raw.is_null() {
            // SAFETY: thread-local Win32 error code lookup.
            return Err(map_win_err(unsafe { GetLastError() }));
        }
        let handle = OwnedHandle(raw);
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: all four `FileTime` pointers are valid writable stack structs.
        let ok =
            unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) };
        if ok == 0 {
            // SAFETY: thread-local Win32 error code lookup.
            return Err(map_win_err(unsafe { GetLastError() }));
        }
        let actual_start = (u64::from(creation.high) << 32) | u64::from(creation.low);
        if actual_start != expected_start_id {
            return Err(SignalError::PidReused);
        }
        // SAFETY: handle carries `PROCESS_TERMINATE` and start time matched.
        if unsafe { TerminateProcess(handle.0, 1) } != 0 {
            Ok(())
        } else {
            // SAFETY: thread-local Win32 error code lookup.
            Err(map_win_err(unsafe { GetLastError() }))
        }
    }
}

#[cfg(target_os = "windows")]
fn send_signal_windows(
    pid: u32,
    expected_start_id: u64,
    signal: ProcessSignal,
) -> Result<(), SignalError> {
    win_proc::send_signal(pid, expected_start_id, signal)
}

/// Parsed fields extracted from Linux `/proc/<pid>/stat`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxProcStat {
    pub comm: String,
    pub state: ProcessState,
    pub ppid: u32,
    pub cpu_ticks: u64,
    pub nice: i32,
    pub threads: u32,
    pub starttime_ticks: u64,
    pub vsize_bytes: u64,
    pub rss_pages: u64,
}

/// Parses Linux `/proc/<pid>/stat` safely even when `comm` contains spaces or `)`.
///
/// Field indices after the last `)`:
/// `0=state`, `1=ppid`, `11=utime`, `12=stime`, `16=nice`, `17=num_threads`,
/// `19=starttime`, `20=vsize`, `21=rss`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_stat(stat: &str) -> Option<LinuxProcStat> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = stat[open + 1..close].to_string();
    let mut fields = stat[close + 1..].split_ascii_whitespace();
    let state_ch = fields.next()?.chars().next()?;
    let state = match state_ch {
        'R' => ProcessState::Running,
        'S' => ProcessState::Sleeping,
        'D' => ProcessState::DiskSleep,
        'T' | 't' => ProcessState::Stopped,
        'Z' => ProcessState::Zombie,
        'I' => ProcessState::Idle,
        'X' | 'x' => ProcessState::Dead,
        _ => ProcessState::Other,
    };
    let ppid: u32 = fields.next()?.parse().ok()?;
    let utime: u64 = fields.nth(9)?.parse().ok()?; // index 11
    let stime: u64 = fields.next()?.parse().ok()?; // index 12
    let nice: i32 = fields.nth(3)?.parse().ok()?; // index 16
    let threads: u32 = fields.next()?.parse().ok()?; // index 17
    let starttime_ticks: u64 = fields.nth(1)?.parse().ok()?; // index 19
    let vsize_bytes: u64 = fields.next()?.parse().ok()?; // index 20
    let rss_raw: i64 = fields.next()?.parse().ok()?; // index 21
    Some(LinuxProcStat {
        comm,
        state,
        ppid,
        cpu_ticks: utime.saturating_add(stime),
        nice,
        threads,
        starttime_ticks,
        vsize_bytes,
        rss_pages: rss_raw.max(0) as u64,
    })
}

/// Parses Linux `/proc/<pid>/io` `read_bytes:` and `write_bytes:` counters.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_io(content: &str) -> Option<(u64, u64)> {
    let mut read_bytes = None;
    let mut write_bytes = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("read_bytes:") {
            read_bytes = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("write_bytes:") {
            write_bytes = rest.trim().parse::<u64>().ok();
        }
    }
    Some((read_bytes?, write_bytes?))
}

/// Formats NUL-delimited Linux `/proc/<pid>/cmdline` bytes into a display string.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn format_linux_cmdline(raw: &[u8]) -> String {
    let trimmed = match raw.iter().rposition(|&b| b != 0) {
        Some(end) => &raw[..=end],
        None => return String::new(),
    };
    let mut out = String::with_capacity(trimmed.len());
    for (idx, part) in trimmed.split(|&b| b == 0).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(&String::from_utf8_lossy(part));
    }
    out
}

/// Previous `(cpu_ticks, optional (read_bytes, write_bytes))` sample baseline per process.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
type ProcBaseline = (u64, Option<(u64, u64)>);

/// Computes delta CPU% and optional disk read/write rates keyed by `(pid, start_id)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn compute_proc_rates(
    prev: Option<ProcBaseline>,
    curr_ticks: u64,
    curr_io: Option<(u64, u64)>,
    elapsed_secs: f64,
    clk_tck: u64,
) -> (f32, Option<f64>, Option<f64>) {
    let valid_window = elapsed_secs.is_finite() && elapsed_secs > 0.0 && clk_tck > 0;
    let Some((prev_ticks, prev_io)) = prev else {
        return (0.0, None, None);
    };
    if !valid_window {
        return (0.0, None, None);
    }
    let delta_ticks = curr_ticks.saturating_sub(prev_ticks) as f64;
    let cpu_pct = (delta_ticks / (elapsed_secs * clk_tck as f64) * 100.0) as f32;
    let cpu_pct = if cpu_pct.is_finite() {
        cpu_pct.max(0.0)
    } else {
        0.0
    };
    let (read_bps, write_bps) = match (prev_io, curr_io) {
        (Some((pr, pw)), Some((cr, cw))) => (
            Some(cr.saturating_sub(pr) as f64 / elapsed_secs),
            Some(cw.saturating_sub(pw) as f64 / elapsed_secs),
        ),
        _ => (None, None),
    };
    (cpu_pct, read_bps, write_bps)
}

#[cfg(target_os = "linux")]
fn read_linux_proc_starttime(pid: u32) -> Option<u64> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_linux_proc_stat(&content).map(|s| s.starttime_ticks)
}

#[cfg(unix)]
fn lookup_pwuid_name(uid: u32) -> Option<String> {
    // SAFETY: `libc::passwd` is a plain C struct; the all-zero bit pattern is valid.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    for _ in 0..3 {
        // SAFETY: `pwd`, `buf`, and `result` are valid writable buffers sized to `buf.len()`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            buf.resize(buf.len().saturating_mul(2), 0);
            continue;
        }
        if rc == 0 && !result.is_null() && !pwd.pw_name.is_null() {
            // SAFETY: `getpwuid_r` populated a valid NUL-terminated string inside `buf`.
            let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
                .to_string_lossy()
                .into_owned();
            return (!name.is_empty()).then_some(name);
        }
        return None;
    }
    None
}

fn sort_processes(procs: &mut [ProcessSnapshot]) {
    procs.sort_by(|a, b| {
        b.cpu_pct
            .total_cmp(&a.cpu_pct)
            .then_with(|| b.mem_rss_bytes.cmp(&a.mem_rss_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });
}

/// Computes per-process macOS disk read/write rates in bytes/sec from cumulative
/// `proc_pid_rusage` counters, clamping resets to zero and omitting rates on tick 1 or errors.
#[cfg(any(target_os = "macos", test))]
fn compute_macos_proc_disk_rates(
    prev_io: Option<(u64, u64)>,
    curr_io: Option<(u64, u64)>,
    elapsed_secs: f64,
) -> (Option<f64>, Option<f64>) {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return (None, None);
    }
    match (prev_io, curr_io) {
        (Some((pr, pw)), Some((cr, cw))) => (
            Some(cr.saturating_sub(pr) as f64 / elapsed_secs),
            Some(cw.saturating_sub(pw) as f64 / elapsed_secs),
        ),
        _ => (None, None),
    }
}

/// Stateful cross-platform collector for live per-process telemetry.
pub(crate) struct ProcessCollector {
    prev_at: Option<Instant>,
    #[cfg(target_os = "linux")]
    prev_samples: std::collections::HashMap<(u32, u64), ProcBaseline>,
    #[cfg(target_os = "linux")]
    cmdline_cache: std::collections::HashMap<(u32, u64), String>,
    #[cfg(target_os = "linux")]
    user_cache: std::collections::HashMap<u32, String>,
    #[cfg(target_os = "linux")]
    clk_tck: u64,
    #[cfg(target_os = "linux")]
    page_size: u64,
    #[cfg(target_os = "linux")]
    mem_total_bytes: u64,
    #[cfg(target_os = "macos")]
    prev_samples: std::collections::HashMap<(u32, u64), ProcBaseline>,
    #[cfg(target_os = "macos")]
    cmdline_cache: std::collections::HashMap<(u32, u64), String>,
    #[cfg(target_os = "macos")]
    user_cache: std::collections::HashMap<u32, String>,
    #[cfg(target_os = "macos")]
    mem_total_bytes: u64,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    sys: Option<sysinfo::System>,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    users: Option<sysinfo::Users>,
    #[cfg(target_os = "windows")]
    start_id_cache: std::collections::HashMap<(u32, u64), u64>,
}

impl ProcessCollector {
    pub(crate) fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `sysconf(_SC_CLK_TCK)` queries a read-only kernel constant.
            let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
            // SAFETY: `sysconf(_SC_PAGESIZE)` queries a read-only kernel constant.
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
            let mem_total_bytes = std::fs::read_to_string("/proc/meminfo")
                .ok()
                .map(|c| crate::live::memory::parse_proc_meminfo(&c).total_bytes)
                .unwrap_or(0);
            Self {
                prev_at: None,
                prev_samples: std::collections::HashMap::new(),
                cmdline_cache: std::collections::HashMap::new(),
                user_cache: load_etc_passwd(),
                clk_tck,
                page_size,
                mem_total_bytes,
            }
        }
        #[cfg(target_os = "macos")]
        {
            Self {
                prev_at: None,
                prev_samples: std::collections::HashMap::new(),
                cmdline_cache: std::collections::HashMap::new(),
                user_cache: std::collections::HashMap::new(),
                mem_total_bytes: crate::macos_ffi::total_mem_bytes(),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Self {
                prev_at: None,
                sys: sysinfo::System::new_with_specifics(
                    sysinfo::RefreshKind::nothing()
                        .with_memory(sysinfo::MemoryRefreshKind::nothing().with_ram()),
                )
                .ok(),
                users: sysinfo::Users::new_with_refreshed_list().ok(),
                #[cfg(target_os = "windows")]
                start_id_cache: std::collections::HashMap::new(),
            }
        }
    }

    pub(crate) fn sample(&mut self) -> Vec<ProcessSnapshot> {
        #[cfg(target_os = "linux")]
        {
            self.sample_linux()
        }
        #[cfg(target_os = "macos")]
        {
            self.sample_macos()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            self.sample_sysinfo()
        }
    }

    #[cfg(target_os = "linux")]
    fn sample_linux(&mut self) -> Vec<ProcessSnapshot> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let now = Instant::now();
        let elapsed_secs = self
            .prev_at
            .map(|p| now.saturating_duration_since(p).as_secs_f64())
            .unwrap_or(0.0);
        let boot_uptime = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_ascii_whitespace().next()?.parse::<f64>().ok())
            .unwrap_or(0.0) as u64;

        let Ok(entries) = std::fs::read_dir("/proc") else {
            self.prev_at = Some(now);
            return Vec::new();
        };

        let mut out = Vec::new();
        let mut next_samples = std::collections::HashMap::new();
        let mut live_keys = std::collections::HashSet::new();
        let mut stat_buf = [0u8; 1024];

        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name_s) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = name_s.parse::<u32>() else {
                continue;
            };
            let proc_dir = entry.path();
            let stat_text = match std::fs::File::open(proc_dir.join("stat")) {
                Ok(mut f) => match f.read(&mut stat_buf) {
                    Ok(n) if n > 0 && n < stat_buf.len() => {
                        String::from_utf8_lossy(&stat_buf[..n]).into_owned()
                    }
                    Ok(n) if n == stat_buf.len() => {
                        match std::fs::read_to_string(proc_dir.join("stat")) {
                            Ok(s) => s,
                            Err(_) => continue,
                        }
                    }
                    _ => continue,
                },
                Err(_) => continue,
            };
            let Some(parsed) = parse_linux_proc_stat(&stat_text) else {
                continue;
            };

            let key = (pid, parsed.starttime_ticks);
            live_keys.insert(key);
            let uid = std::fs::metadata(&proc_dir).ok().map(|m| m.uid());
            let user = match uid {
                Some(u) => self
                    .user_cache
                    .entry(u)
                    .or_insert_with(|| lookup_pwuid_name(u).unwrap_or_else(|| u.to_string()))
                    .clone(),
                None => String::new(),
            };
            let cmdline = self
                .cmdline_cache
                .entry(key)
                .or_insert_with(|| {
                    std::fs::read(proc_dir.join("cmdline"))
                        .ok()
                        .map(|raw| format_linux_cmdline(&raw))
                        .unwrap_or_default()
                })
                .clone();

            let io_now = std::fs::read_to_string(proc_dir.join("io"))
                .ok()
                .and_then(|s| parse_linux_proc_io(&s));
            let prev = self.prev_samples.get(&key).copied();
            let (cpu_pct, disk_read_bytes_per_sec, disk_write_bytes_per_sec) =
                compute_proc_rates(prev, parsed.cpu_ticks, io_now, elapsed_secs, self.clk_tck);
            next_samples.insert(key, (parsed.cpu_ticks, io_now));

            let mem_rss_bytes = parsed.rss_pages.saturating_mul(self.page_size);
            let mem_pct = if self.mem_total_bytes > 0 {
                (mem_rss_bytes as f64 / self.mem_total_bytes as f64 * 100.0).clamp(0.0, 100.0)
                    as f32
            } else {
                0.0
            };
            let start_secs = parsed.starttime_ticks / self.clk_tck;
            let uptime_secs = boot_uptime.saturating_sub(start_secs);

            out.push(ProcessSnapshot {
                pid,
                ppid: parsed.ppid,
                uid,
                user,
                name: parsed.comm,
                cmdline,
                state: parsed.state,
                cpu_pct,
                mem_rss_bytes,
                mem_virt_bytes: parsed.vsize_bytes,
                mem_pct,
                disk_read_bytes_per_sec,
                disk_write_bytes_per_sec,
                threads: parsed.threads,
                nice: Some(parsed.nice),
                uptime_secs,
                start_id: parsed.starttime_ticks,
            });
        }

        self.cmdline_cache.retain(|k, _| live_keys.contains(k));
        self.prev_samples = next_samples;
        self.prev_at = Some(now);
        sort_processes(&mut out);
        out
    }

    #[cfg(target_os = "macos")]
    fn sample_macos(&mut self) -> Vec<ProcessSnapshot> {
        let now = Instant::now();
        let elapsed_ns = self
            .prev_at
            .map(|p| now.saturating_duration_since(p).as_secs_f64() * 1e9)
            .unwrap_or(0.0);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let (raws, numer, denom) = crate::macos_ffi::list_live_procs();
        let mut out = Vec::with_capacity(raws.len());
        let mut next_samples = std::collections::HashMap::with_capacity(raws.len());
        let mut live_keys = std::collections::HashSet::with_capacity(raws.len());

        for r in raws {
            let key = (r.pid, r.start_id);
            live_keys.insert(key);
            let prev = self.prev_samples.get(&key).copied();
            let cpu_pct = if let Some((prev_ticks, _)) = prev {
                if denom > 0 && elapsed_ns.is_finite() && elapsed_ns > 0.0 {
                    let delta = r.cpu_time_ticks.saturating_sub(prev_ticks) as f64;
                    let cpu_ns = delta * (f64::from(numer) / f64::from(denom));
                    let pct = (cpu_ns / elapsed_ns * 100.0) as f32;
                    if pct.is_finite() {
                        pct.max(0.0)
                    } else {
                        0.0
                    }
                } else {
                    0.0
                }
            } else {
                0.0
            };
            let (disk_read_bytes_per_sec, disk_write_bytes_per_sec) = compute_macos_proc_disk_rates(
                prev.and_then(|(_, io)| io),
                r.disk_io,
                elapsed_ns / 1e9,
            );
            next_samples.insert(key, (r.cpu_time_ticks, r.disk_io));

            let user = self
                .user_cache
                .entry(r.uid)
                .or_insert_with(|| lookup_pwuid_name(r.uid).unwrap_or_else(|| r.uid.to_string()))
                .clone();
            let cmdline = self
                .cmdline_cache
                .entry(key)
                .or_insert_with(|| {
                    crate::macos_ffi::get_proc_pidpath(r.pid as i32).unwrap_or_default()
                })
                .clone();
            let state = match r.status {
                1 => ProcessState::Idle,
                2 => ProcessState::Running,
                3 => ProcessState::Sleeping,
                4 => ProcessState::Stopped,
                5 => ProcessState::Zombie,
                _ => ProcessState::Other,
            };
            let mem_pct = if self.mem_total_bytes > 0 {
                (r.rss_bytes as f64 / self.mem_total_bytes as f64 * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            };

            out.push(ProcessSnapshot {
                pid: r.pid,
                ppid: r.ppid,
                uid: Some(r.uid),
                user,
                name: r.name,
                cmdline,
                state,
                cpu_pct,
                mem_rss_bytes: r.rss_bytes,
                mem_virt_bytes: r.virt_bytes,
                mem_pct,
                disk_read_bytes_per_sec,
                disk_write_bytes_per_sec,
                threads: r.threads,
                nice: Some(r.nice),
                uptime_secs: now_unix.saturating_sub(r.start_tvsec),
                start_id: r.start_id,
            });
        }

        self.cmdline_cache.retain(|k, _| live_keys.contains(k));
        self.prev_samples = next_samples;
        self.prev_at = Some(now);
        sort_processes(&mut out);
        out
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn sample_sysinfo(&mut self) -> Vec<ProcessSnapshot> {
        let now = Instant::now();
        let elapsed_secs = self
            .prev_at
            .map(|p| now.saturating_duration_since(p).as_secs_f64())
            .unwrap_or(0.0);
        let has_baseline = self.prev_at.is_some() && elapsed_secs.is_finite() && elapsed_secs > 0.0;

        let Some(ref mut sys) = self.sys else {
            self.prev_at = Some(now);
            return Vec::new();
        };
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::All,
            true,
            sysinfo::ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage()
                .with_user(sysinfo::UpdateKind::OnlyIfNotSet)
                .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet)
                .without_tasks(),
        );
        let total_mem = sys.total_memory();
        let mut out = Vec::with_capacity(sys.processes().len());
        #[cfg(target_os = "windows")]
        let mut live_keys = std::collections::HashSet::with_capacity(sys.processes().len());

        for (&pid_obj, proc_) in sys.processes() {
            let pid = pid_obj.as_u32();
            let ppid = proc_.parent().map(|p| p.as_u32()).unwrap_or(0);
            let user = proc_
                .user_id()
                .and_then(|uid| self.users.as_ref()?.get_user_by_id(uid))
                .map(|u| u.name().to_string())
                .unwrap_or_default();
            let cmdline = proc_
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let state = match proc_.status() {
                sysinfo::ProcessStatus::Run => ProcessState::Running,
                sysinfo::ProcessStatus::Sleep => ProcessState::Sleeping,
                sysinfo::ProcessStatus::Stop | sysinfo::ProcessStatus::Tracing => {
                    ProcessState::Stopped
                }
                sysinfo::ProcessStatus::Zombie => ProcessState::Zombie,
                sysinfo::ProcessStatus::Idle => ProcessState::Idle,
                sysinfo::ProcessStatus::Dead => ProcessState::Dead,
                _ => ProcessState::Other,
            };
            let du = proc_.disk_usage();
            let (disk_read_bytes_per_sec, disk_write_bytes_per_sec) = if has_baseline {
                (
                    Some(du.read_bytes as f64 / elapsed_secs),
                    Some(du.written_bytes as f64 / elapsed_secs),
                )
            } else {
                (None, None)
            };
            let rss = proc_.memory();
            let mem_pct = if total_mem > 0 {
                (rss as f64 / total_mem as f64 * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            };
            let start_time = proc_.start_time();
            #[cfg(target_os = "windows")]
            let start_id = {
                let key = (pid, start_time);
                live_keys.insert(key);
                *self
                    .start_id_cache
                    .entry(key)
                    .or_insert_with(|| win_proc::query_start_id(pid).unwrap_or(start_time))
            };
            #[cfg(not(target_os = "windows"))]
            let start_id = start_time;

            out.push(ProcessSnapshot {
                pid,
                ppid,
                uid: None,
                user,
                name: proc_.name().to_string_lossy().into_owned(),
                cmdline,
                state,
                cpu_pct: if has_baseline { proc_.cpu_usage() } else { 0.0 },
                mem_rss_bytes: rss,
                mem_virt_bytes: proc_.virtual_memory(),
                mem_pct,
                disk_read_bytes_per_sec,
                disk_write_bytes_per_sec,
                threads: 0,
                nice: None,
                uptime_secs: proc_.run_time(),
                start_id,
            });
        }

        #[cfg(target_os = "windows")]
        self.start_id_cache.retain(|k, _| live_keys.contains(k));
        self.prev_at = Some(now);
        sort_processes(&mut out);
        out
    }
}

#[cfg(target_os = "linux")]
fn load_etc_passwd() -> std::collections::HashMap<u32, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(content) = std::fs::read_to_string("/etc/passwd") else {
        return map;
    };
    for line in content.lines() {
        let mut parts = line.split(':');
        let (Some(name), Some(_pw), Some(uid_s)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Ok(uid) = uid_s.parse::<u32>() {
            map.entry(uid).or_insert_with(|| name.to_string());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_linux_proc_stat_handles_spaces_parens_and_negative_nice() {
        let stat = "4242 (my (weird) proc) R 100 4242 100 0 -1 4194304 10 0 0 0 120 30 0 0 15 -5 4 0 55555 204800 512 18446744073709551615";
        let parsed = parse_linux_proc_stat(stat).expect("valid stat");
        assert_eq!(parsed.comm, "my (weird) proc");
        assert_eq!(parsed.state, ProcessState::Running);
        assert_eq!(parsed.ppid, 100);
        assert_eq!(parsed.cpu_ticks, 150);
        assert_eq!(parsed.nice, -5);
        assert_eq!(parsed.threads, 4);
        assert_eq!(parsed.starttime_ticks, 55555);
        assert_eq!(parsed.vsize_bytes, 204800);
        assert_eq!(parsed.rss_pages, 512);
    }

    #[test]
    fn parse_linux_proc_stat_rejects_malformed_lines() {
        assert_eq!(parse_linux_proc_stat("not a stat line"), None);
        assert_eq!(parse_linux_proc_stat("1 )backwards( S 0"), None);
        assert_eq!(parse_linux_proc_stat("1 (short) S 0 1"), None);
    }

    #[test]
    fn parse_linux_proc_io_and_cmdline_work() {
        let io = "rchar: 100\nwchar: 200\nread_bytes: 4096\nwrite_bytes: 8192\n";
        assert_eq!(parse_linux_proc_io(io), Some((4096, 8192)));
        assert_eq!(parse_linux_proc_io("rchar: 1\n"), None);
        assert_eq!(
            format_linux_cmdline(b"/usr/bin/tach\0--theme\0nord\0\0"),
            "/usr/bin/tach --theme nord"
        );
        assert_eq!(format_linux_cmdline(b"\0\0"), "");
    }

    #[test]
    fn compute_proc_rates_handles_first_tick_deltas_and_reset() {
        // First tick (no baseline): 0 CPU and None disk rates.
        assert_eq!(
            compute_proc_rates(None, 500, Some((1000, 2000)), 1.0, 100),
            (0.0, None, None)
        );
        // Normal delta: +50 ticks over 1.0s at 100 Hz => 50% of 1 core.
        let (cpu, r, w) = compute_proc_rates(
            Some((500, Some((1000, 2000)))),
            550,
            Some((3000, 1500)),
            1.0,
            100,
        );
        assert!((cpu - 50.0).abs() < 0.01);
        assert_eq!(r, Some(2000.0));
        assert_eq!(w, Some(0.0)); // reset clamped to 0
    }

    #[test]
    fn live_process_collector_finds_self_and_guards_pid_reuse() {
        let mut collector = crate::live::LiveCollector::new();
        let snap = collector.sample_masked(crate::live::LiveMask::PROCESSES);
        let procs = snap.processes.expect("processes requested");
        let own_pid = std::process::id();
        let own = procs
            .iter()
            .find(|p| p.pid == own_pid)
            .expect("current test process present");
        assert!(own.start_id > 0);
        assert_eq!(
            send_process_signal(
                own_pid,
                own.start_id.wrapping_add(1),
                ProcessSignal::Terminate
            ),
            Err(SignalError::PidReused)
        );
        assert_eq!(
            send_process_signal(0, 0, ProcessSignal::Terminate),
            Err(SignalError::NotFound)
        );
    }

    #[test]
    fn compute_macos_proc_disk_rates_handles_deltas_first_tick_and_guards() {
        assert_eq!(
            compute_macos_proc_disk_rates(None, Some((1024, 2048)), 1.0),
            (None, None)
        );
        assert_eq!(
            compute_macos_proc_disk_rates(Some((1000, 2000)), None, 1.0),
            (None, None)
        );
        assert_eq!(
            compute_macos_proc_disk_rates(Some((1000, 2000)), Some((3000, 1500)), 0.0),
            (None, None)
        );
        assert_eq!(
            compute_macos_proc_disk_rates(Some((1000, 2000)), Some((3000, 1500)), f64::NAN),
            (None, None)
        );
        assert_eq!(
            compute_macos_proc_disk_rates(Some((1000, 2000)), Some((3000, 1500)), 2.0),
            (Some(1000.0), Some(0.0))
        );
    }
}
