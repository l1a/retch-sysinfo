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

/// Detailed on-demand per-process snapshot returned by [`inspect_process`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProcessDetail {
    /// Process identifier (`PID`).
    pub pid: u32,
    /// Parent process identifier (`PPID`).
    pub ppid: u32,
    /// OS-specific start-time identity matching [`ProcessSnapshot::start_id`].
    pub start_id: u64,
    /// Process group ID (`PGID`), when available.
    pub pgid: Option<u32>,
    /// Session ID (`SID`), when available.
    pub sid: Option<u32>,
    /// Numeric owner user ID (`UID`), when available.
    pub uid: Option<u32>,
    /// Numeric primary group ID (`GID`), when available.
    pub gid: Option<u32>,
    /// Resolved primary group name (or numeric GID fallback), when available.
    pub group: Option<String>,
    /// Resolved executable binary path, when readable.
    pub exe: Option<String>,
    /// Whether the underlying executable was unlinked or replaced on disk (Linux ` (deleted)`).
    pub exe_deleted: bool,
    /// Current working directory (`CWD`), when readable.
    pub cwd: Option<String>,
    /// Process root directory (`chroot`/mount root), when readable.
    pub root: Option<String>,
    /// Full live command line (including full `KERN_PROCARGS2` arguments on macOS), when readable.
    pub cmdline: Option<String>,
    /// Controlling terminal name (for example `pts/5`, `tty1`, `ttys000`), when attached.
    pub tty: Option<String>,
    /// Kernel scheduling priority value, when reported.
    pub priority: Option<i32>,
    /// Scheduling nice value on Unix platforms, when reported.
    pub nice: Option<i32>,
    /// Last CPU logical core index on which the process ran (Linux `/proc/<pid>/stat` `processor`).
    pub cpu_core: Option<u32>,
    /// Allowed CPU core affinity list (Linux `Cpus_allowed_list`, for example `"0-15"`).
    pub cpu_affinity: Option<String>,
    /// Cumulative user-mode CPU time in milliseconds.
    pub cpu_user_ms: Option<u64>,
    /// Cumulative kernel/system-mode CPU time in milliseconds.
    pub cpu_system_ms: Option<u64>,
    /// Peak resident memory (`VmHWM` on Linux, `ri_lifetime_max_phys_footprint` on macOS, `PeakWorkingSetSize` on Windows), in bytes.
    pub mem_peak_rss_bytes: Option<u64>,
    /// Anonymous resident memory (`RssAnon` on Linux), in bytes.
    pub mem_anon_bytes: Option<u64>,
    /// File-backed resident memory (`RssFile` on Linux), in bytes.
    pub mem_file_bytes: Option<u64>,
    /// Shared resident memory (`RssShmem` on Linux), in bytes.
    pub mem_shared_bytes: Option<u64>,
    /// Physical memory footprint (`ri_phys_footprint` on macOS), in bytes.
    pub mem_phys_footprint_bytes: Option<u64>,
    /// Swapped-out or pagefile memory (`VmSwap` on Linux, `PagefileUsage` on Windows), in bytes.
    pub mem_swap_bytes: Option<u64>,
    /// Minor (soft) page fault count (or total page faults on Windows).
    pub minor_faults: Option<u64>,
    /// Major (hard / pagein) page fault count.
    pub major_faults: Option<u64>,
    /// Voluntary context switches (Linux).
    pub voluntary_ctxt_switches: Option<u64>,
    /// Involuntary/preempted context switches (Linux).
    pub nonvoluntary_ctxt_switches: Option<u64>,
    /// Total context switches (`voluntary + nonvoluntary` on Linux; `pti_csw` on macOS).
    pub total_ctxt_switches: Option<u64>,
    /// Cumulative physical storage bytes read.
    pub io_read_bytes: Option<u64>,
    /// Cumulative physical storage bytes written.
    pub io_write_bytes: Option<u64>,
    /// Cumulative logical bytes passed to read syscalls (Linux `rchar`).
    pub io_rchar_bytes: Option<u64>,
    /// Cumulative logical bytes passed to write syscalls (Linux `wchar`, macOS `ri_logical_writes`).
    pub io_wchar_bytes: Option<u64>,
    /// Cumulative read I/O operation or syscall count.
    pub io_read_syscalls: Option<u64>,
    /// Cumulative write I/O operation or syscall count.
    pub io_write_syscalls: Option<u64>,
    /// Current open file descriptor (Unix) or handle (Windows) count.
    pub open_fds: Option<u32>,
    /// Soft open-file-descriptor limit (`RLIMIT_NOFILE`), omitted if unlimited.
    pub fd_soft_limit: Option<u64>,
    /// Hard open-file-descriptor limit (`RLIMIT_NOFILE`), omitted if unlimited.
    pub fd_hard_limit: Option<u64>,
    /// Linux OOM killer score (`0..=1000`).
    pub oom_score: Option<i32>,
    /// Linux OOM killer score adjustment (`-1000..=1000`).
    pub oom_score_adj: Option<i32>,
    /// Linux cgroup path (v2 preferred, v1 fallback).
    pub cgroup: Option<String>,
    /// Kernel wait channel symbol when sleeping (Linux `/proc/<pid>/wchan`, omitted when `"0"` or empty).
    pub wchan: Option<String>,
    /// Linux seccomp filter mode (`"disabled"`, `"strict"`, or `"filter"`).
    pub seccomp: Option<String>,
    /// Tracing debugger PID when non-zero (Linux `TracerPid`).
    pub tracer_pid: Option<u32>,
    /// Count of environment variables exposed by the process (values are never exposed).
    pub env_count: Option<u32>,
}

/// Inspects detailed on-demand metadata for a single running process.
///
/// When `expected_start_id` is `Some`, returns `None` if the target PID no longer matches
/// that start-time identity (guarding against PID reuse before and after collection).
/// Environment variable values are never read or returned — only [`ProcessDetail::env_count`].
pub fn inspect_process(pid: u32, expected_start_id: Option<u64>) -> Option<ProcessDetail> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        inspect_process_linux(pid, expected_start_id)
    }
    #[cfg(target_os = "macos")]
    {
        inspect_process_macos(pid, expected_start_id)
    }
    #[cfg(target_os = "windows")]
    {
        inspect_process_windows(pid, expected_start_id)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (pid, expected_start_id);
        None
    }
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

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct ProcessMemoryCounters {
        cb: u32,
        pub(super) page_fault_count: u32,
        pub(super) peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pub(super) pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        pub(super) read_transfer_count: u64,
        pub(super) write_transfer_count: u64,
        pub(super) other_transfer_count: u64,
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
        fn GetProcessHandleCount(process: *mut c_void, handle_count: *mut u32) -> i32;
        fn GetProcessIoCounters(process: *mut c_void, io_counters: *mut IoCounters) -> i32;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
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

    pub(super) fn inspect(
        pid: u32,
        expected_start_id: Option<u64>,
    ) -> Option<super::ProcessDetail> {
        if pid == 0 {
            return None;
        }
        // SAFETY: Querying process metadata requires only `PROCESS_QUERY_LIMITED_INFORMATION`.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle(raw);
        let filetime_to_u64 = |ft: &FileTime| (u64::from(ft.high) << 32) | u64::from(ft.low);
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: All four `FileTime` pointers refer to valid writable stack storage.
        let times_ok =
            unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) };
        if times_ok == 0 {
            return None;
        }
        let start_id = filetime_to_u64(&creation);
        if let Some(expected) = expected_start_id {
            if start_id != expected {
                return None;
            }
        }
        let cpu_user_ms = Some(filetime_to_u64(&user) / 10_000);
        let cpu_system_ms = Some(filetime_to_u64(&kernel) / 10_000);

        let mut handle_count: u32 = 0;
        // SAFETY: `handle.0` is a valid process handle and `handle_count` is writable.
        let open_fds = (unsafe { GetProcessHandleCount(handle.0, &mut handle_count) } != 0)
            .then_some(handle_count);

        let mut mem = ProcessMemoryCounters {
            cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
            ..Default::default()
        };
        let mem_size = mem.cb;
        // SAFETY: `mem` is initialized with `cb = size_of::<ProcessMemoryCounters>()`.
        let mem_ok = unsafe { K32GetProcessMemoryInfo(handle.0, &mut mem, mem_size) } != 0;

        let mut io = IoCounters::default();
        // SAFETY: `io` points to valid writable `IoCounters` storage.
        let io_ok = unsafe { GetProcessIoCounters(handle.0, &mut io) } != 0;

        let mut detail = super::ProcessDetail {
            pid,
            start_id,
            cpu_user_ms,
            cpu_system_ms,
            mem_peak_rss_bytes: mem_ok.then_some(mem.peak_working_set_size as u64),
            mem_swap_bytes: mem_ok.then_some(mem.pagefile_usage as u64),
            minor_faults: mem_ok.then_some(u64::from(mem.page_fault_count)),
            io_read_bytes: io_ok.then_some(io.read_transfer_count),
            io_write_bytes: io_ok.then_some(io.write_transfer_count),
            io_read_syscalls: io_ok.then_some(io.read_operation_count),
            io_write_syscalls: io_ok.then_some(io.write_operation_count),
            open_fds,
            ..Default::default()
        };

        if let Ok(mut sys) = sysinfo::System::new_with_specifics(sysinfo::RefreshKind::nothing()) {
            let target = sysinfo::Pid::from_u32(pid);
            sys.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::Some(&[target]),
                true,
                sysinfo::ProcessRefreshKind::nothing()
                    .with_exe(sysinfo::UpdateKind::Always)
                    .with_cwd(sysinfo::UpdateKind::Always)
                    .with_root(sysinfo::UpdateKind::Always)
                    .with_cmd(sysinfo::UpdateKind::Always)
                    .with_environ(sysinfo::UpdateKind::Always)
                    .without_tasks(),
            );
            if let Some(p) = sys.process(target) {
                detail.ppid = p.parent().map(|pp| pp.as_u32()).unwrap_or(0);
                detail.exe = p.exe().map(|path| path.to_string_lossy().into_owned());
                detail.cwd = p.cwd().map(|path| path.to_string_lossy().into_owned());
                detail.root = p.root().map(|path| path.to_string_lossy().into_owned());
                let cmd = p
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" ");
                if !cmd.is_empty() {
                    detail.cmdline = Some(cmd);
                }
                detail.env_count = Some(p.environ().len() as u32);
            }
        }

        // Re-verify creation time after auxiliary queries so PID reuse cannot mix snapshots.
        let mut creation2 = FileTime::default();
        // SAFETY: All four `FileTime` pointers refer to valid writable stack storage.
        let verify_ok =
            unsafe { GetProcessTimes(handle.0, &mut creation2, &mut exit, &mut kernel, &mut user) };
        if verify_ok == 0 || filetime_to_u64(&creation2) != start_id {
            return None;
        }
        Some(detail)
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

#[cfg(target_os = "windows")]
fn inspect_process_windows(pid: u32, expected_start_id: Option<u64>) -> Option<ProcessDetail> {
    win_proc::inspect(pid, expected_start_id)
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

#[cfg(unix)]
fn lookup_grgid_name(gid: u32) -> Option<String> {
    // SAFETY: `libc::group` is a plain C struct; the all-zero bit pattern is valid.
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 1024];
    let mut result: *mut libc::group = std::ptr::null_mut();
    for _ in 0..3 {
        // SAFETY: `grp`, `buf`, and `result` are valid writable buffers sized to `buf.len()`.
        let rc = unsafe {
            libc::getgrgid_r(
                gid as libc::gid_t,
                &mut grp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            buf.resize(buf.len().saturating_mul(2), 0);
            continue;
        }
        if rc == 0 && !result.is_null() && !grp.gr_name.is_null() {
            // SAFETY: `getgrgid_r` populated a valid NUL-terminated string inside `buf`.
            let name = unsafe { std::ffi::CStr::from_ptr(grp.gr_name) }
                .to_string_lossy()
                .into_owned();
            return (!name.is_empty()).then_some(name);
        }
        return None;
    }
    None
}

/// Detailed fields extracted from Linux `/proc/<pid>/stat`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxProcStatDetail {
    pub ppid: u32,
    pub pgid: Option<u32>,
    pub sid: Option<u32>,
    pub tty_nr: i32,
    pub minflt: u64,
    pub majflt: u64,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub priority: i32,
    pub nice: i32,
    pub starttime_ticks: u64,
    pub processor: Option<u32>,
}

/// Parses extended fields from Linux `/proc/<pid>/stat` safely even when `comm` contains spaces or `)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_stat_detail(stat: &str) -> Option<LinuxProcStatDetail> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let fields: Vec<&str> = stat[close + 1..].split_ascii_whitespace().collect();
    if fields.len() < 20 || fields[0].is_empty() {
        return None;
    }
    let ppid = fields[1].parse::<u32>().ok()?;
    let pgid = fields[2]
        .parse::<i32>()
        .ok()
        .and_then(|v| (v > 0).then_some(v as u32));
    let sid = fields[3]
        .parse::<i32>()
        .ok()
        .and_then(|v| (v > 0).then_some(v as u32));
    let tty_nr = fields[4].parse::<i32>().ok()?;
    let minflt = fields[7].parse::<u64>().ok()?;
    let majflt = fields[9].parse::<u64>().ok()?;
    let utime_ticks = fields[11].parse::<u64>().ok()?;
    let stime_ticks = fields[12].parse::<u64>().ok()?;
    let priority = fields[15].parse::<i32>().ok()?;
    let nice = fields[16].parse::<i32>().ok()?;
    let starttime_ticks = fields[19].parse::<u64>().ok()?;
    let processor = fields.get(36).and_then(|s| s.parse::<u32>().ok());
    Some(LinuxProcStatDetail {
        ppid,
        pgid,
        sid,
        tty_nr,
        minflt,
        majflt,
        utime_ticks,
        stime_ticks,
        priority,
        nice,
        starttime_ticks,
        processor,
    })
}

/// Decodes Linux `/proc/<pid>/stat` `tty_nr` into a short terminal name.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn decode_linux_tty(tty_nr: i32) -> Option<String> {
    if tty_nr <= 0 {
        return None;
    }
    let dev = tty_nr as u32;
    let major = (dev >> 8) & 0xfff;
    let minor = (dev & 0xff) | ((dev >> 12) & 0xfff00);
    let label = match major {
        4 if minor < 64 => format!("tty{minor}"),
        4 => format!("ttyS{}", minor - 64),
        136..=143 => format!("pts/{}", (major - 136) * 256 + minor),
        188 => format!("ttyUSB{minor}"),
        204 => format!("ttyAMA{minor}"),
        _ => format!("tty({major}:{minor})"),
    };
    Some(label)
}

/// Converts kernel clock ticks to milliseconds using `clk_tck`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn ticks_to_ms(ticks: u64, clk_tck: u64) -> u64 {
    ((u128::from(ticks) * 1000) / u128::from(clk_tck.max(1))) as u64
}

/// Parsed fields extracted from Linux `/proc/<pid>/status`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LinuxProcStatusDetail {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub tracer_pid: Option<u32>,
    pub mem_peak_rss_bytes: Option<u64>,
    pub mem_anon_bytes: Option<u64>,
    pub mem_file_bytes: Option<u64>,
    pub mem_shared_bytes: Option<u64>,
    pub mem_swap_bytes: Option<u64>,
    pub cpu_affinity: Option<String>,
    pub voluntary_ctxt_switches: Option<u64>,
    pub nonvoluntary_ctxt_switches: Option<u64>,
    pub seccomp: Option<String>,
}

#[cfg(any(target_os = "linux", test))]
fn parse_kb_bytes(value: &str) -> Option<u64> {
    value
        .split_ascii_whitespace()
        .next()
        .and_then(|n| n.parse::<u64>().ok())
        .map(|kb| kb.saturating_mul(1024))
}

#[cfg(any(target_os = "linux", test))]
fn parse_effective_id(value: &str) -> Option<u32> {
    let mut parts = value.split_ascii_whitespace();
    let real = parts.next();
    let effective = parts.next();
    effective.or(real).and_then(|s| s.parse::<u32>().ok())
}

/// Parses memory breakdown, ownership, affinity, context-switch, tracer, and seccomp fields from `/proc/<pid>/status`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_status(content: &str) -> LinuxProcStatusDetail {
    let mut out = LinuxProcStatusDetail::default();
    for line in content.lines() {
        let Some((key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let val = raw_val.trim();
        match key {
            "Uid" => out.uid = parse_effective_id(val),
            "Gid" => out.gid = parse_effective_id(val),
            "TracerPid" => {
                out.tracer_pid = val.parse::<u32>().ok().filter(|&p| p > 0);
            }
            "VmHWM" => out.mem_peak_rss_bytes = parse_kb_bytes(val),
            "RssAnon" => out.mem_anon_bytes = parse_kb_bytes(val),
            "RssFile" => out.mem_file_bytes = parse_kb_bytes(val),
            "RssShmem" => out.mem_shared_bytes = parse_kb_bytes(val),
            "VmSwap" => out.mem_swap_bytes = parse_kb_bytes(val),
            "Cpus_allowed_list" => {
                if !val.is_empty() {
                    out.cpu_affinity = Some(val.to_string());
                }
            }
            "voluntary_ctxt_switches" => out.voluntary_ctxt_switches = val.parse::<u64>().ok(),
            "nonvoluntary_ctxt_switches" => {
                out.nonvoluntary_ctxt_switches = val.parse::<u64>().ok();
            }
            "Seccomp" => {
                out.seccomp = match val {
                    "0" => Some("disabled".to_string()),
                    "1" => Some("strict".to_string()),
                    "2" => Some("filter".to_string()),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    out
}

/// Cumulative I/O counters extracted from Linux `/proc/<pid>/io`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LinuxProcIoDetail {
    pub rchar: Option<u64>,
    pub wchar: Option<u64>,
    pub syscr: Option<u64>,
    pub syscw: Option<u64>,
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
}

/// Parses individual cumulative counters from Linux `/proc/<pid>/io`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_io_detail(content: &str) -> LinuxProcIoDetail {
    let mut out = LinuxProcIoDetail::default();
    for line in content.lines() {
        let Some((key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let parsed = raw_val.trim().parse::<u64>().ok();
        match key {
            "rchar" => out.rchar = parsed,
            "wchar" => out.wchar = parsed,
            "syscr" => out.syscr = parsed,
            "syscw" => out.syscw = parsed,
            "read_bytes" => out.read_bytes = parsed,
            "write_bytes" => out.write_bytes = parsed,
            _ => {}
        }
    }
    out
}

/// Parses `(soft, hard)` open-file-descriptor limits from Linux `/proc/<pid>/limits`, mapping `"unlimited"` to `None`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_fd_limits(content: &str) -> (Option<u64>, Option<u64>) {
    let parse_lim = |tok: &str| {
        if tok == "unlimited" {
            None
        } else {
            tok.parse::<u64>().ok()
        }
    };
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            let mut toks = rest.split_ascii_whitespace();
            let soft = toks.next().and_then(parse_lim);
            let hard = toks.next().and_then(parse_lim);
            return (soft, hard);
        }
    }
    (None, None)
}

/// Selects the cgroup v2 path (`0::...`) when present, otherwise falling back to cgroup v1.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_cgroup(content: &str) -> Option<String> {
    let mut v1_non_root: Option<String> = None;
    let mut v1_root: Option<String> = None;
    for line in content.lines() {
        let line = line.trim();
        if let Some(path) = line.strip_prefix("0::") {
            let p = path.trim();
            if !p.is_empty() {
                return Some(p.to_string());
            }
            continue;
        }
        let mut parts = line.splitn(3, ':');
        let (_hier, _ctrls, Some(path)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let p = path.trim();
        if p.is_empty() {
            continue;
        }
        if p == "/" {
            if v1_root.is_none() {
                v1_root = Some(p.to_string());
            }
        } else if v1_non_root.is_none() {
            v1_non_root = Some(p.to_string());
        }
    }
    v1_non_root.or(v1_root)
}

/// Strips a trailing `" (deleted)"` marker from a Linux `/proc/<pid>/exe` symlink target.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_exe_link(raw: &str) -> (String, bool) {
    if let Some(stripped) = raw.strip_suffix(" (deleted)") {
        (stripped.to_string(), true)
    } else {
        (raw.to_string(), false)
    }
}

/// Normalizes Linux `/proc/<pid>/wchan`, omitting empty strings and `"0"`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_wchan(content: &str) -> Option<String> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "0" {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Counts non-empty NUL-delimited entries in `/proc/<pid>/environ` without retaining values.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn count_linux_environ(raw: &[u8]) -> u32 {
    raw.split(|&b| b == 0).filter(|s| !s.is_empty()).count() as u32
}

/// Decodes macOS `proc_bsdinfo::e_tdev` into a short terminal name.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn decode_macos_tty(e_tdev: u32) -> Option<String> {
    if e_tdev == 0 || e_tdev == u32::MAX {
        return None;
    }
    let major = (e_tdev >> 24) & 0xff;
    let minor = e_tdev & 0x00ff_ffff;
    let label = match major {
        16 => format!("ttys{minor:03}"),
        _ => format!("tty({major}:{minor})"),
    };
    Some(label)
}

/// Parses a macOS `KERN_PROCARGS2` buffer into `(cmdline, env_count)` without exposing env values.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_macos_kern_procargs2(raw: &[u8]) -> (Option<String>, Option<u32>) {
    if raw.len() < 4 {
        return (None, None);
    }
    let argc = i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if argc <= 0 {
        return (None, None);
    }
    let mut pos = 4usize;
    // Skip executable path and NUL padding preceding argv[0].
    let Some(exec_end) = raw[pos..].iter().position(|&b| b == 0) else {
        return (None, None);
    };
    pos += exec_end;
    while pos < raw.len() && raw[pos] == 0 {
        pos += 1;
    }
    let mut args = Vec::with_capacity((argc as usize).min(64));
    let mut parsed_args = 0usize;
    for _ in 0..(argc as usize) {
        if pos >= raw.len() {
            break;
        }
        let end = raw[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| pos + rel)
            .unwrap_or(raw.len());
        parsed_args += 1;
        if end > pos {
            args.push(String::from_utf8_lossy(&raw[pos..end]).into_owned());
        }
        pos = end.saturating_add(1);
    }
    let cmdline = if args.is_empty() {
        None
    } else {
        Some(args.join(" "))
    };
    let argv_complete = parsed_args == argc as usize;
    let env_count = if argv_complete {
        let mut count: u32 = 0;
        while pos < raw.len() {
            let end = raw[pos..]
                .iter()
                .position(|&b| b == 0)
                .map(|rel| pos + rel)
                .unwrap_or(raw.len());
            if end == pos {
                break;
            }
            count = count.saturating_add(1);
            pos = end.saturating_add(1);
        }
        Some(count)
    } else {
        None
    };
    (cmdline, env_count)
}

#[cfg(target_os = "linux")]
fn inspect_process_linux(pid: u32, expected_start_id: Option<u64>) -> Option<ProcessDetail> {
    if !is_valid_unix_pid(pid) {
        return None;
    }
    let proc_dir = format!("/proc/{pid}");
    let stat_text = std::fs::read_to_string(format!("{proc_dir}/stat")).ok()?;
    let stat = parse_linux_proc_stat_detail(&stat_text)?;
    if let Some(expected) = expected_start_id {
        if stat.starttime_ticks != expected {
            return None;
        }
    }
    // SAFETY: `sysconf(_SC_CLK_TCK)` queries a read-only kernel constant.
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;

    let status = std::fs::read_to_string(format!("{proc_dir}/status"))
        .ok()
        .map(|c| parse_linux_proc_status(&c))
        .unwrap_or_default();
    let io = std::fs::read_to_string(format!("{proc_dir}/io"))
        .ok()
        .map(|c| parse_linux_proc_io_detail(&c))
        .unwrap_or_default();
    let (fd_soft_limit, fd_hard_limit) = std::fs::read_to_string(format!("{proc_dir}/limits"))
        .ok()
        .map(|c| parse_linux_fd_limits(&c))
        .unwrap_or((None, None));
    let cgroup = std::fs::read_to_string(format!("{proc_dir}/cgroup"))
        .ok()
        .and_then(|c| parse_linux_cgroup(&c));
    let wchan = std::fs::read_to_string(format!("{proc_dir}/wchan"))
        .ok()
        .and_then(|c| parse_linux_wchan(&c));
    let oom_score = std::fs::read_to_string(format!("{proc_dir}/oom_score"))
        .ok()
        .and_then(|c| c.trim().parse::<i32>().ok());
    let oom_score_adj = std::fs::read_to_string(format!("{proc_dir}/oom_score_adj"))
        .ok()
        .and_then(|c| c.trim().parse::<i32>().ok());
    let cmdline = std::fs::read(format!("{proc_dir}/cmdline"))
        .ok()
        .map(|raw| format_linux_cmdline(&raw))
        .filter(|s| !s.is_empty());
    let (exe, exe_deleted) = match std::fs::read_link(format!("{proc_dir}/exe")) {
        Ok(path) => {
            let (clean, deleted) = parse_linux_exe_link(&path.to_string_lossy());
            (Some(clean), deleted)
        }
        Err(_) => (None, false),
    };
    let cwd = std::fs::read_link(format!("{proc_dir}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let root = std::fs::read_link(format!("{proc_dir}/root"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let open_fds = std::fs::read_dir(format!("{proc_dir}/fd"))
        .ok()
        .map(|iter| iter.filter_map(Result::ok).count() as u32);
    let env_count = std::fs::read(format!("{proc_dir}/environ"))
        .ok()
        .map(|raw| count_linux_environ(&raw));
    let group = status
        .gid
        .and_then(|g| lookup_grgid_name(g).or_else(|| Some(g.to_string())));
    let total_ctxt_switches = match (
        status.voluntary_ctxt_switches,
        status.nonvoluntary_ctxt_switches,
    ) {
        (Some(v), Some(n)) => Some(v.saturating_add(n)),
        (Some(v), None) => Some(v),
        (None, Some(n)) => Some(n),
        (None, None) => None,
    };

    // Re-verify start identity after reading `/proc` files so PID reuse cannot mix snapshots.
    if read_linux_proc_starttime(pid) != Some(stat.starttime_ticks) {
        return None;
    }

    Some(ProcessDetail {
        pid,
        ppid: stat.ppid,
        start_id: stat.starttime_ticks,
        pgid: stat.pgid,
        sid: stat.sid,
        uid: status.uid,
        gid: status.gid,
        group,
        exe,
        exe_deleted,
        cwd,
        root,
        cmdline,
        tty: decode_linux_tty(stat.tty_nr),
        priority: Some(stat.priority),
        nice: Some(stat.nice),
        cpu_core: stat.processor,
        cpu_affinity: status.cpu_affinity,
        cpu_user_ms: Some(ticks_to_ms(stat.utime_ticks, clk_tck)),
        cpu_system_ms: Some(ticks_to_ms(stat.stime_ticks, clk_tck)),
        mem_peak_rss_bytes: status.mem_peak_rss_bytes,
        mem_anon_bytes: status.mem_anon_bytes,
        mem_file_bytes: status.mem_file_bytes,
        mem_shared_bytes: status.mem_shared_bytes,
        mem_phys_footprint_bytes: None,
        mem_swap_bytes: status.mem_swap_bytes,
        minor_faults: Some(stat.minflt),
        major_faults: Some(stat.majflt),
        voluntary_ctxt_switches: status.voluntary_ctxt_switches,
        nonvoluntary_ctxt_switches: status.nonvoluntary_ctxt_switches,
        total_ctxt_switches,
        io_read_bytes: io.read_bytes,
        io_write_bytes: io.write_bytes,
        io_rchar_bytes: io.rchar,
        io_wchar_bytes: io.wchar,
        io_read_syscalls: io.syscr,
        io_write_syscalls: io.syscw,
        open_fds,
        fd_soft_limit,
        fd_hard_limit,
        oom_score,
        oom_score_adj,
        cgroup,
        wchan,
        seccomp: status.seccomp,
        tracer_pid: status.tracer_pid,
        env_count,
    })
}

#[cfg(target_os = "macos")]
fn inspect_process_macos(pid: u32, expected_start_id: Option<u64>) -> Option<ProcessDetail> {
    if !is_valid_unix_pid(pid) {
        return None;
    }
    let raw = crate::macos_ffi::inspect_proc_macos(pid as i32, expected_start_id)?;
    let group = lookup_grgid_name(raw.gid).or_else(|| Some(raw.gid.to_string()));
    Some(ProcessDetail {
        pid: raw.pid,
        ppid: raw.ppid,
        start_id: raw.start_id,
        pgid: raw.pgid,
        sid: raw.sid,
        uid: Some(raw.uid),
        gid: Some(raw.gid),
        group,
        exe: raw.exe,
        exe_deleted: false,
        cwd: raw.cwd,
        root: raw.root,
        cmdline: raw.cmdline,
        tty: decode_macos_tty(raw.e_tdev),
        priority: raw.priority,
        nice: Some(raw.nice),
        cpu_user_ms: raw.cpu_user_ms,
        cpu_system_ms: raw.cpu_system_ms,
        mem_peak_rss_bytes: raw.mem_peak_rss_bytes,
        mem_phys_footprint_bytes: raw.mem_phys_footprint_bytes,
        minor_faults: raw.minor_faults,
        major_faults: raw.major_faults,
        total_ctxt_switches: raw.total_ctxt_switches,
        io_read_bytes: raw.io_read_bytes,
        io_write_bytes: raw.io_write_bytes,
        io_wchar_bytes: raw.io_wchar_bytes,
        open_fds: raw.open_fds,
        env_count: raw.env_count,
        ..Default::default()
    })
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

    #[test]
    fn parse_linux_proc_stat_detail_and_tty_decoding() {
        // Real captured /proc/self/stat line plus spaces/parens in comm.
        let stat = "212686 (my (cat) proc) R 212685 212685 212684 34821 212685 4194304 331 0 7 0 120 35 0 0 20 -5 1 0 1974638 18731008 1546 18446744073709551615 94314003566592 94314012558669 140725678239776 0 0 0 0 1 0 0 0 0 17 16 0 0 0 0 0 94314012564216 94314013029200 94314198081536 140725678247313 140725678247333 140725678247333 140725678256091 0";
        let d = parse_linux_proc_stat_detail(stat).expect("valid stat detail");
        assert_eq!(d.ppid, 212685);
        assert_eq!(d.pgid, Some(212685));
        assert_eq!(d.sid, Some(212684));
        assert_eq!(d.tty_nr, 34821);
        assert_eq!(d.minflt, 331);
        assert_eq!(d.majflt, 7);
        assert_eq!(d.utime_ticks, 120);
        assert_eq!(d.stime_ticks, 35);
        assert_eq!(d.priority, 20);
        assert_eq!(d.nice, -5);
        assert_eq!(d.starttime_ticks, 1974638);
        assert_eq!(d.processor, Some(16));
        assert_eq!(ticks_to_ms(d.utime_ticks, 100), 1200);
        assert_eq!(ticks_to_ms(d.stime_ticks, 100), 350);

        // Short stat without optional processor field (index 36).
        let short = "42 (worker) S 1 42 42 0 0 0 10 0 0 0 5 2 0 0 20 0 1 0 999";
        let sd = parse_linux_proc_stat_detail(short).expect("valid short stat");
        assert_eq!(sd.processor, None);
        assert_eq!(sd.pgid, Some(42));

        // Malformed inputs rejected.
        assert_eq!(parse_linux_proc_stat_detail("not valid"), None);
        assert_eq!(parse_linux_proc_stat_detail("1 )bad( S 0"), None);
        assert_eq!(parse_linux_proc_stat_detail("1 (short) S 0 1"), None);

        // TTY decoding.
        assert_eq!(decode_linux_tty(0), None);
        assert_eq!(decode_linux_tty(-1), None);
        assert_eq!(decode_linux_tty(34821).as_deref(), Some("pts/5"));
        assert_eq!(decode_linux_tty((4 << 8) | 1).as_deref(), Some("tty1"));
        assert_eq!(decode_linux_tty((4 << 8) | 64).as_deref(), Some("ttyS0"));
        assert_eq!(decode_linux_tty((188 << 8) | 2).as_deref(), Some("ttyUSB2"));
        assert_eq!(decode_linux_tty(204 << 8).as_deref(), Some("ttyAMA0"));
    }

    #[test]
    fn parse_linux_proc_status_io_limits_cgroup_exe_wchan_and_environ() {
        let status = "\
Name:\tcat
Uid:\t1000\t1001\t1000\t1000
Gid:\t1000\t1002\t1000\t1000
TracerPid:\t0
VmHWM:\t    6760 kB
RssAnon:\t     788 kB
RssFile:\t    5972 kB
RssShmem:\t       0 kB
VmSwap:\t     128 kB
Seccomp:\t2
Cpus_allowed_list:\t0-31
voluntary_ctxt_switches:\t12
nonvoluntary_ctxt_switches:\t3
";
        let st = parse_linux_proc_status(status);
        assert_eq!(st.uid, Some(1001));
        assert_eq!(st.gid, Some(1002));
        assert_eq!(st.tracer_pid, None);
        assert_eq!(st.mem_peak_rss_bytes, Some(6760 * 1024));
        assert_eq!(st.mem_anon_bytes, Some(788 * 1024));
        assert_eq!(st.mem_file_bytes, Some(5972 * 1024));
        assert_eq!(st.mem_shared_bytes, Some(0));
        assert_eq!(st.mem_swap_bytes, Some(128 * 1024));
        assert_eq!(st.seccomp.as_deref(), Some("filter"));
        assert_eq!(st.cpu_affinity.as_deref(), Some("0-31"));
        assert_eq!(st.voluntary_ctxt_switches, Some(12));
        assert_eq!(st.nonvoluntary_ctxt_switches, Some(3));

        let traced = parse_linux_proc_status("TracerPid:\t4242\nSeccomp:\t0\n");
        assert_eq!(traced.tracer_pid, Some(4242));
        assert_eq!(traced.seccomp.as_deref(), Some("disabled"));

        let io =
            "rchar: 10449\nwchar: 512\nsyscr: 14\nsyscw: 2\nread_bytes: 4096\nwrite_bytes: 8192\n";
        let parsed_io = parse_linux_proc_io_detail(io);
        assert_eq!(parsed_io.rchar, Some(10449));
        assert_eq!(parsed_io.wchar, Some(512));
        assert_eq!(parsed_io.syscr, Some(14));
        assert_eq!(parsed_io.syscw, Some(2));
        assert_eq!(parsed_io.read_bytes, Some(4096));
        assert_eq!(parsed_io.write_bytes, Some(8192));

        let limits = "\
Limit                     Soft Limit           Hard Limit           Units
Max open files            524288               unlimited            files
";
        assert_eq!(parse_linux_fd_limits(limits), (Some(524288), None));
        assert_eq!(
            parse_linux_fd_limits(
                "Max open files            1024                 4096                 files\n"
            ),
            (Some(1024), Some(4096))
        );

        let cg_v2 = "0::/user.slice/user-1000.slice/app.scope\n";
        assert_eq!(
            parse_linux_cgroup(cg_v2).as_deref(),
            Some("/user.slice/user-1000.slice/app.scope")
        );
        let cg_v1 = "12:memory:/\n6:pids:/system.slice/demo.service\n";
        assert_eq!(
            parse_linux_cgroup(cg_v1).as_deref(),
            Some("/system.slice/demo.service")
        );

        assert_eq!(
            parse_linux_exe_link("/usr/bin/tach"),
            ("/usr/bin/tach".to_string(), false)
        );
        assert_eq!(
            parse_linux_exe_link("/usr/bin/tach (deleted)"),
            ("/usr/bin/tach".to_string(), true)
        );

        assert_eq!(parse_linux_wchan("0\n"), None);
        assert_eq!(parse_linux_wchan(""), None);
        assert_eq!(parse_linux_wchan("ep_poll\n").as_deref(), Some("ep_poll"));

        assert_eq!(count_linux_environ(b"HOME=/home/a\0PATH=/bin\0\0"), 2);
        assert_eq!(count_linux_environ(b"\0\0"), 0);
    }

    #[test]
    fn parse_macos_kern_procargs2_and_tty_decoding() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3i32.to_ne_bytes());
        buf.extend_from_slice(b"/usr/bin/demo\0\0\0");
        buf.extend_from_slice(b"/usr/bin/demo\0--flag\0value\0");
        buf.extend_from_slice(b"HOME=/Users/demo\0TERM=xterm-256color\0\0");
        let (cmdline, env_count) = parse_macos_kern_procargs2(&buf);
        assert_eq!(cmdline.as_deref(), Some("/usr/bin/demo --flag value"));
        assert_eq!(env_count, Some(2));

        // Invalid argc and truncated buffers return (None, None).
        assert_eq!(parse_macos_kern_procargs2(&[]), (None, None));
        assert_eq!(
            parse_macos_kern_procargs2(&0i32.to_ne_bytes()),
            (None, None)
        );
        assert_eq!(
            parse_macos_kern_procargs2(&(-1i32).to_ne_bytes()),
            (None, None)
        );
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&2i32.to_ne_bytes());
        trunc.extend_from_slice(b"/bin/a");
        assert_eq!(parse_macos_kern_procargs2(&trunc), (None, None));

        // TTY decoding.
        assert_eq!(decode_macos_tty(0), None);
        assert_eq!(decode_macos_tty(u32::MAX), None);
        assert_eq!(decode_macos_tty((16 << 24) | 3).as_deref(), Some("ttys003"));
        assert_eq!(decode_macos_tty((4 << 24) | 1).as_deref(), Some("tty(4:1)"));
    }

    #[test]
    fn inspect_process_finds_self_and_rejects_mismatched_start_id() {
        let mut collector = crate::live::LiveCollector::new();
        let snap = collector.sample_masked(crate::live::LiveMask::PROCESSES);
        let procs = snap.processes.expect("processes requested");
        let own_pid = std::process::id();
        let own = procs
            .iter()
            .find(|p| p.pid == own_pid)
            .expect("current test process present");
        let detail = inspect_process(own_pid, Some(own.start_id)).expect("inspect self");
        assert_eq!(detail.pid, own_pid);
        assert_eq!(detail.start_id, own.start_id);
        assert!(detail.exe.as_deref().is_some_and(|s| !s.is_empty()));
        assert!(detail.cwd.as_deref().is_some_and(|s| !s.is_empty()));
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        assert!(detail.open_fds.is_some());

        // Compile-time check that `ProcessDetail` implements both `Serialize` and `Deserialize`.
        fn assert_serde<T: Serialize + for<'de> Deserialize<'de>>() {}
        assert_serde::<ProcessDetail>();

        // PID-reuse guard and PID 0 rejection.
        assert_eq!(
            inspect_process(own_pid, Some(own.start_id.wrapping_add(1))),
            None
        );
        assert_eq!(inspect_process(0, None), None);

        #[cfg(target_os = "linux")]
        {
            assert!(detail.cgroup.is_some());
            assert!(detail.cpu_affinity.is_some());
            assert!(detail.oom_score.is_some());
            assert!(detail.fd_soft_limit.is_some() || detail.fd_hard_limit.is_some());
            assert!(detail.group.is_some());
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_proc_ffi_struct_layouts_match_win32_abi() {
        let usize_sz = std::mem::size_of::<usize>();
        assert_eq!(
            std::mem::size_of::<win_proc::ProcessMemoryCounters>(),
            8 + 8 * usize_sz
        );
        assert_eq!(
            std::mem::offset_of!(win_proc::ProcessMemoryCounters, page_fault_count),
            4
        );
        assert_eq!(
            std::mem::offset_of!(win_proc::ProcessMemoryCounters, peak_working_set_size),
            8
        );
        assert_eq!(
            std::mem::offset_of!(win_proc::ProcessMemoryCounters, pagefile_usage),
            8 + 6 * usize_sz
        );
        assert_eq!(std::mem::size_of::<win_proc::IoCounters>(), 48);
        assert_eq!(
            std::mem::offset_of!(win_proc::IoCounters, read_transfer_count),
            24
        );
        assert_eq!(
            std::mem::offset_of!(win_proc::IoCounters, write_transfer_count),
            32
        );
        assert_eq!(
            std::mem::offset_of!(win_proc::IoCounters, other_transfer_count),
            40
        );
    }
}
