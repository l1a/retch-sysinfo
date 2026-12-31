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
    /// Systemd unit name derived from the Linux cgroup path (for example `"sshd.service"` or `"app-firefox-1234.scope"`), when available.
    #[serde(default)]
    pub systemd_unit: Option<String>,
    /// Container or sandbox identifier derived from the Linux cgroup path (for example `"podman:a1b2c3d4e5f6"`, `"docker:a1b2c3d4e5f6"`, or `"flatpak:org.mozilla.firefox"`), when available.
    #[serde(default)]
    pub container: Option<String>,
    /// Kernel wait channel symbol when sleeping (Linux `/proc/<pid>/wchan`, omitted when `"0"` or empty).
    pub wchan: Option<String>,
    /// Linux seccomp filter mode (`"disabled"`, `"strict"`, or `"filter"`).
    pub seccomp: Option<String>,
    /// Tracing debugger PID when non-zero (Linux `TracerPid`).
    pub tracer_pid: Option<u32>,
    /// Count of environment variables exposed by the process (values are never exposed).
    pub env_count: Option<u32>,
    /// Active IPv4/IPv6 TCP and UDP sockets owned by the process, sorted and deduplicated.
    #[serde(default)]
    pub sockets: Vec<ProcessSocket>,
    /// Count of open Unix domain sockets owned by the process, when reported.
    #[serde(default)]
    pub unix_sockets: Option<u32>,
    /// Deduplicated named Unix domain socket endpoints owned by the process.
    #[serde(default)]
    pub unix_socket_entries: Vec<ProcessUnixSocket>,
    /// Whether socket enumeration succeeded for the process (`Some(true)` when the OS
    /// descriptor or socket table was readable even if empty, `Some(false)` when blocked
    /// by permissions or OS restrictions, `None` when unsupported or absent in legacy data).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sockets_readable: Option<bool>,
}

/// Single key/value environment variable returned on demand by [`inspect_process_env`].
///
/// Kept separate from [`ProcessDetail`] and [`crate::live::LiveSnapshot`] so secrets never
/// enter headless JSON output or background polling.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProcessEnvVar {
    /// Environment variable name (non-empty).
    pub key: String,
    /// Raw environment variable value (may be empty).
    pub value: String,
}

/// Transport protocol and address family for a [`ProcessSocket`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[non_exhaustive]
pub enum SocketProtocol {
    /// IPv4 TCP socket.
    #[default]
    Tcp,
    /// IPv6 TCP socket.
    Tcp6,
    /// IPv4 UDP socket.
    Udp,
    /// IPv6 UDP socket.
    Udp6,
}

/// Normalized connection state for a [`ProcessSocket`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[non_exhaustive]
pub enum SocketState {
    /// Listening for incoming connections.
    Listen,
    /// Active connected session.
    Established,
    /// Client connection initiation sent (`SYN_SENT`).
    SynSent,
    /// Incoming connection request received (`SYN_RECV`).
    SynRecv,
    /// Local half-close initiated (`FIN_WAIT1`).
    FinWait1,
    /// Local half-close acknowledged (`FIN_WAIT2`).
    FinWait2,
    /// Waiting after close before reuse (`TIME_WAIT`).
    TimeWait,
    /// Unbound or closed socket.
    Close,
    /// Remote half-close received (`CLOSE_WAIT`).
    CloseWait,
    /// Awaiting final acknowledgment after close (`LAST_ACK`).
    LastAck,
    /// Simultaneous close exchange (`CLOSING`).
    Closing,
    /// Bound UDP socket with no fixed remote peer.
    Bound,
    /// Any unrecognized or platform-specific state.
    #[default]
    Other,
}

/// Single IPv4 or IPv6 TCP/UDP socket owned by an inspected process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProcessSocket {
    /// Transport protocol and IP family.
    pub protocol: SocketProtocol,
    /// Bound local IP address.
    pub local_addr: std::net::IpAddr,
    /// Bound local port number.
    pub local_port: u16,
    /// Connected remote IP address (`None` for listening or unconnected sockets).
    pub remote_addr: Option<std::net::IpAddr>,
    /// Connected remote port number (`None` for listening or unconnected sockets).
    pub remote_port: Option<u16>,
    /// Normalized socket state.
    pub state: SocketState,
    /// Cumulative TCP payload bytes transmitted on this socket, when reported (Linux `NETLINK_SOCK_DIAG` `tcpi_bytes_sent`, falling back to `tcpi_bytes_acked` on older kernels). Omitted on `Listen` sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    /// Cumulative TCP payload bytes received on this socket, when reported (Linux `NETLINK_SOCK_DIAG` `tcpi_bytes_received`). Omitted on `Listen` sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<u64>,
    /// Smoothed TCP round-trip time in microseconds, when measured (`> 0`, Linux `tcpi_rtt`). Omitted on `Listen` sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u32>,
    /// Cumulative TCP retransmitted segments on this socket, when reported (Linux `tcpi_total_retrans`). Omitted on `Listen` sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmits: Option<u32>,
    /// Bytes currently queued in the socket receive buffer, when reported (Linux `/proc/<pid>/net/*` or `NETLINK_SOCK_DIAG`; macOS `soi_rcv.sbi_cc`). Omitted on `Listen` sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recv_queue_bytes: Option<u32>,
    /// Bytes currently queued in the socket send buffer, when reported (Linux `/proc/<pid>/net/*` or `NETLINK_SOCK_DIAG`; macOS `soi_snd.sbi_cc`). Omitted on `Listen` sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_queue_bytes: Option<u32>,
}

/// Deduplicated named Unix domain socket endpoint owned by an inspected process.
///
/// Identical `(state, path, peer_path)` sockets within the process are collapsed into a
/// single entry with [`count`](Self::count) recording the number of distinct socket
/// inodes/handles (for example, multiple accepted server connections or multiple client
/// connections to the same daemon). Unnamed sockets (such as anonymous `socketpair()` IPC
/// channels) are excluded here and remain counted in [`ProcessDetail::unix_sockets`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProcessUnixSocket {
    /// Bound local filesystem path (for example `"/run/user/1000/wayland-0"`) or Linux
    /// abstract socket name (`"@/tmp/.X11-unix/X0"`), when bound locally.
    pub path: Option<String>,
    /// Connected peer filesystem path or Linux abstract socket name, when resolved
    /// (via Linux `NETLINK_SOCK_DIAG` `UNIX_DIAG_PEER` or macOS `unsi_caddr`).
    pub peer_path: Option<String>,
    /// Normalized socket state (`Listen`, `Established`, `Bound`, `Close`, or `Other`).
    pub state: SocketState,
    /// Number of distinct process socket inodes or handles collapsed into this entry (`>= 1`).
    pub count: u32,
}

impl Default for ProcessSocket {
    fn default() -> Self {
        Self {
            protocol: SocketProtocol::default(),
            local_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            local_port: 0,
            remote_addr: None,
            remote_port: None,
            state: SocketState::default(),
            bytes_sent: None,
            bytes_received: None,
            rtt_us: None,
            retransmits: None,
            recv_queue_bytes: None,
            send_queue_bytes: None,
        }
    }
}

/// Reads environment variables on demand for a single running process.
///
/// Kept intentionally separate from [`inspect_process`] and [`ProcessDetail`] so sensitive
/// values never enter headless `--json`/`--jsonl` output or background telemetry snapshots.
/// When `expected_start_id` is `Some`, returns `None` if the target PID no longer matches
/// that start-time identity (checked both before and after reading).
pub fn inspect_process_env(pid: u32, expected_start_id: Option<u64>) -> Option<Vec<ProcessEnvVar>> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        inspect_process_env_linux(pid, expected_start_id)
    }
    #[cfg(target_os = "macos")]
    {
        inspect_process_env_macos(pid, expected_start_id)
    }
    #[cfg(target_os = "windows")]
    {
        inspect_process_env_windows(pid, expected_start_id)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (pid, expected_start_id);
        None
    }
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

/// Win32 `PROCESSENTRY32W` returned by `Process32FirstW` / `Process32NextW`.
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
pub(crate) struct ProcessEntry32W {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u16; 260],
}

#[cfg(target_os = "windows")]
mod win_proc {
    use super::{ProcessSignal, SignalError};
    use std::ffi::c_void;

    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_VM_READ: u32 = 0x0010;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        pub(super) dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct MibTcp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        pub(super) dw_state: u32,
        pub(super) dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct MibUdpRowOwnerPid {
        dw_local_addr: u32,
        dw_local_port: u32,
        pub(super) dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct MibUdp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        pub(super) dw_owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            p_udp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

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
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(snapshot: *mut c_void, lppe: *mut super::ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: *mut c_void, lppe: *mut super::ProcessEntry32W) -> i32;
        fn TerminateProcess(process: *mut c_void, exit_code: u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    pub(super) fn query_process_thread_counts() -> std::collections::HashMap<u32, u32> {
        const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
        const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
        let mut counts = std::collections::HashMap::new();
        // SAFETY: taking a process snapshot requires no handle arguments.
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return counts;
        }
        let handle = OwnedHandle(raw);
        let mut entry = super::ProcessEntry32W {
            dw_size: std::mem::size_of::<super::ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; 260],
        };
        // SAFETY: `handle` is a valid toolhelp snapshot and `entry.dw_size` matches `sizeof(PROCESSENTRY32W)`.
        let mut ok = unsafe { Process32FirstW(handle.0, &mut entry) };
        while ok != 0 {
            counts.insert(entry.th32_process_id, entry.cnt_threads);
            // SAFETY: `handle` and `entry` remain valid for the duration of enumeration.
            ok = unsafe { Process32NextW(handle.0, &mut entry) };
        }
        counts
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

        let (sockets, sockets_readable) = query_process_sockets(pid);
        detail.sockets = sockets;
        detail.sockets_readable = Some(sockets_readable);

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

    fn query_mib_table(mut call: impl FnMut(*mut c_void, *mut u32) -> u32) -> Option<Vec<u32>> {
        let mut size: u32 = 0;
        let rc = call(std::ptr::null_mut(), &mut size);
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
        if size < 4 {
            return None;
        }
        for _ in 0..3 {
            let words = (size as usize).div_ceil(4);
            let mut buf = vec![0u32; words];
            let mut out_size = (buf.len() * 4) as u32;
            let rc = call(buf.as_mut_ptr().cast::<c_void>(), &mut out_size);
            if rc == 0 {
                return Some(buf);
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            size = out_size.max(size.saturating_mul(2));
        }
        None
    }

    fn iter_mib_rows<R: Copy>(buf: &[u32], mut f: impl FnMut(R)) {
        let Some(&count_u32) = buf.first() else {
            return;
        };
        let count = count_u32 as usize;
        let row_size = std::mem::size_of::<R>();
        let bytes_avail = buf.len().saturating_mul(4).saturating_sub(4);
        if count
            .checked_mul(row_size)
            .is_none_or(|need| need > bytes_avail)
        {
            return;
        }
        // SAFETY: Bounds check above confirms `buf` holds `4 + count * size_of::<R>()` bytes.
        unsafe {
            let base = buf.as_ptr().cast::<u8>().add(4);
            for i in 0..count {
                let row = std::ptr::read_unaligned(base.add(i * row_size).cast::<R>());
                f(row);
            }
        }
    }

    fn query_process_sockets(pid: u32) -> (Vec<super::ProcessSocket>, bool) {
        let mut sockets = Vec::new();
        let mut any_table_ok = false;
        if let Some(buf) = query_mib_table(|ptr, sz| {
            // SAFETY: `ptr` is null for sizing or points to `sz` writable bytes.
            unsafe { GetExtendedTcpTable(ptr, sz, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) }
        }) {
            any_table_ok = true;
            iter_mib_rows::<MibTcpRowOwnerPid>(&buf, |row| {
                if row.dw_owning_pid == pid {
                    sockets.push(super::decode_windows_tcp4_row(
                        row.dw_state,
                        row.dw_local_addr,
                        row.dw_local_port,
                        row.dw_remote_addr,
                        row.dw_remote_port,
                    ));
                }
            });
        }
        if let Some(buf) = query_mib_table(|ptr, sz| {
            // SAFETY: `ptr` is null for sizing or points to `sz` writable bytes.
            unsafe { GetExtendedTcpTable(ptr, sz, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) }
        }) {
            any_table_ok = true;
            iter_mib_rows::<MibTcp6RowOwnerPid>(&buf, |row| {
                if row.dw_owning_pid == pid {
                    sockets.push(super::decode_windows_tcp6_row(
                        row.dw_state,
                        row.uc_local_addr,
                        row.dw_local_port,
                        row.uc_remote_addr,
                        row.dw_remote_port,
                    ));
                }
            });
        }
        if let Some(buf) = query_mib_table(|ptr, sz| {
            // SAFETY: `ptr` is null for sizing or points to `sz` writable bytes.
            unsafe { GetExtendedUdpTable(ptr, sz, 0, AF_INET, UDP_TABLE_OWNER_PID, 0) }
        }) {
            any_table_ok = true;
            iter_mib_rows::<MibUdpRowOwnerPid>(&buf, |row| {
                if row.dw_owning_pid == pid {
                    sockets.push(super::decode_windows_udp4_row(
                        row.dw_local_addr,
                        row.dw_local_port,
                    ));
                }
            });
        }
        if let Some(buf) = query_mib_table(|ptr, sz| {
            // SAFETY: `ptr` is null for sizing or points to `sz` writable bytes.
            unsafe { GetExtendedUdpTable(ptr, sz, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0) }
        }) {
            any_table_ok = true;
            iter_mib_rows::<MibUdp6RowOwnerPid>(&buf, |row| {
                if row.dw_owning_pid == pid {
                    sockets.push(super::decode_windows_udp6_row(
                        row.uc_local_addr,
                        row.dw_local_port,
                    ));
                }
            });
        }
        super::sort_and_dedup_sockets(&mut sockets);
        (sockets, any_table_ok)
    }

    pub(super) fn inspect_env(
        pid: u32,
        expected_start_id: Option<u64>,
    ) -> Option<Vec<super::ProcessEnvVar>> {
        if pid == 0 {
            return None;
        }
        // SAFETY: Querying creation time requires only `PROCESS_QUERY_LIMITED_INFORMATION`.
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

        let mut sys = sysinfo::System::new_with_specifics(sysinfo::RefreshKind::nothing()).ok()?;
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing()
                .with_environ(sysinfo::UpdateKind::Always)
                .without_tasks(),
        );
        let proc_ = sys.process(target)?;
        let raw_env = proc_.environ();
        if raw_env.is_empty() {
            // Distinguish genuinely empty env from insufficient read permissions.
            // SAFETY: Probing read access with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`.
            let probe = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
            if probe.is_null() {
                return None;
            }
            let _probe_handle = OwnedHandle(probe);
        }
        let mut vars: Vec<super::ProcessEnvVar> = raw_env
            .iter()
            .filter_map(|entry| super::parse_env_entry(&entry.to_string_lossy()))
            .collect();
        super::sort_env_vars(&mut vars);

        // Re-verify creation time after reading PEB environ to guard against PID reuse.
        let mut creation2 = FileTime::default();
        // SAFETY: All four `FileTime` pointers refer to valid writable stack storage.
        let verify_ok =
            unsafe { GetProcessTimes(handle.0, &mut creation2, &mut exit, &mut kernel, &mut user) };
        if verify_ok == 0 || filetime_to_u64(&creation2) != start_id {
            return None;
        }
        Some(vars)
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

#[cfg(target_os = "windows")]
fn inspect_process_env_windows(
    pid: u32,
    expected_start_id: Option<u64>,
) -> Option<Vec<ProcessEnvVar>> {
    win_proc::inspect_env(pid, expected_start_id)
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

#[cfg(any(target_os = "linux", test))]
fn short_hex_id(s: &str) -> Option<String> {
    if s.len() >= 12 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s[..12].to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn unescape_systemd_unit_segment(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 2] as char).to_digit(16),
                (bytes[i + 3] as char).to_digit(16),
            ) {
                let val = ((hi << 4) | lo) as u8;
                if (0x20..=0x7E).contains(&val) {
                    out.push(val);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Derives `(systemd_unit, container)` metadata from a Linux cgroup path without reading process environments.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_cgroup_meta(cgroup: &str) -> (Option<String>, Option<String>) {
    let segs: Vec<&str> = cgroup.split('/').filter(|s| !s.is_empty()).collect();

    let systemd_unit = segs
        .iter()
        .rev()
        .find(|s| {
            [".service", ".scope", ".mount", ".socket", ".timer", ".swap"]
                .iter()
                .any(|ext| s.ends_with(ext))
        })
        .or_else(|| segs.iter().rev().find(|s| s.ends_with(".slice")))
        .map(|s| (*s).to_string());

    let mut container = None;
    for (i, &seg) in segs.iter().enumerate().rev() {
        if let Some(rest) = seg
            .strip_prefix("app-flatpak-")
            .and_then(|s| s.strip_suffix(".scope"))
        {
            let app = match rest.rsplit_once('-') {
                Some((base, suffix))
                    if !base.is_empty()
                        && !suffix.is_empty()
                        && suffix.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    base
                }
                _ => rest,
            };
            let decoded = unescape_systemd_unit_segment(app);
            if !decoded.is_empty() {
                container = Some(format!("flatpak:{decoded}"));
                break;
            }
        }
        if let Some(rest) = seg
            .strip_prefix("libpod-")
            .and_then(|s| s.strip_suffix(".scope"))
        {
            if !rest.starts_with("conmon-") && !rest.starts_with("pause-") {
                if let Some(id) = short_hex_id(rest) {
                    container = Some(format!("podman:{id}"));
                    break;
                }
            }
            continue;
        }
        if let Some(rest) = seg
            .strip_prefix("docker-")
            .and_then(|s| s.strip_suffix(".scope"))
        {
            if let Some(id) = short_hex_id(rest) {
                container = Some(format!("docker:{id}"));
                break;
            }
        }
        if let Some(rest) = seg
            .strip_prefix("cri-containerd-")
            .and_then(|s| s.strip_suffix(".scope"))
        {
            if let Some(id) = short_hex_id(rest) {
                container = Some(format!("containerd:{id}"));
                break;
            }
        }
        if let Some(rest) = seg
            .strip_prefix("crio-")
            .and_then(|s| s.strip_suffix(".scope"))
        {
            if !rest.starts_with("conmon-") {
                if let Some(id) = short_hex_id(rest) {
                    container = Some(format!("crio:{id}"));
                    break;
                }
            }
            continue;
        }
        if let Some(rest) = seg
            .strip_prefix("systemd-nspawn@")
            .and_then(|s| s.strip_suffix(".service"))
        {
            let decoded = unescape_systemd_unit_segment(rest);
            if !decoded.is_empty() {
                container = Some(format!("nspawn:{decoded}"));
                break;
            }
        }
        if let Some(name) = seg.strip_prefix("lxc.payload.") {
            if !name.is_empty() {
                container = Some(format!("lxc:{name}"));
                break;
            }
        }
        if seg.starts_with("snap.") && (seg.ends_with(".scope") || seg.ends_with(".service")) {
            if let Some((pkg, _)) = seg.strip_prefix("snap.").and_then(|s| s.split_once('.')) {
                if !pkg.is_empty() {
                    container = Some(format!("snap:{pkg}"));
                    break;
                }
            }
        }
        if i > 0 {
            let parent = segs[i - 1];
            if parent == "docker" {
                if let Some(id) = short_hex_id(seg) {
                    container = Some(format!("docker:{id}"));
                    break;
                }
            }
            if parent == "lxc" && !seg.starts_with("lxc.monitor") && !seg.is_empty() {
                container = Some(format!("lxc:{seg}"));
                break;
            }
            if segs[..i].iter().any(|anc| anc.starts_with("kubepods")) && seg.len() == 64 {
                if let Some(id) = short_hex_id(seg) {
                    container = Some(format!("k8s:{id}"));
                    break;
                }
            }
        }
    }

    (systemd_unit, container)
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

/// Parses a single `KEY=VALUE` environment entry, skipping malformed entries and empty keys
/// (including Windows drive pseudo-entries like `=C:=...`).
pub(crate) fn parse_env_entry(entry: &str) -> Option<ProcessEnvVar> {
    let (key, value) = entry.split_once('=')?;
    if key.is_empty() {
        return None;
    }
    Some(ProcessEnvVar {
        key: key.to_string(),
        value: value.to_string(),
    })
}

/// Sorts environment variables deterministically by key then value.
pub(crate) fn sort_env_vars(vars: &mut [ProcessEnvVar]) {
    vars.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.value.cmp(&b.value)));
}

/// Parses NUL-delimited Linux `/proc/<pid>/environ` bytes into sorted [`ProcessEnvVar`] pairs.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_environ(raw: &[u8]) -> Vec<ProcessEnvVar> {
    let mut vars: Vec<ProcessEnvVar> = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| parse_env_entry(&String::from_utf8_lossy(s)))
        .collect();
    sort_env_vars(&mut vars);
    vars
}

/// Returns a deterministic display priority for socket states (`Listen` and `Established` first).
fn socket_state_rank(state: SocketState) -> u8 {
    match state {
        SocketState::Listen => 0,
        SocketState::Established => 1,
        SocketState::SynSent | SocketState::SynRecv => 2,
        SocketState::FinWait1
        | SocketState::FinWait2
        | SocketState::CloseWait
        | SocketState::Closing
        | SocketState::LastAck
        | SocketState::TimeWait => 3,
        SocketState::Bound => 4,
        SocketState::Close => 5,
        SocketState::Other => 6,
    }
}

/// Populates receive/send queue byte counts on non-listening sockets.
///
/// Linux `TCP_LISTEN` sockets report `sk_max_ack_backlog` in `wqueue` rather than
/// outbound queued bytes, so queue fields stay `None` on [`SocketState::Listen`].
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(crate) fn apply_socket_queues(sock: &mut ProcessSocket, recv_q: u32, send_q: u32) {
    if sock.state != SocketState::Listen {
        sock.recv_queue_bytes = Some(recv_q);
        sock.send_queue_bytes = Some(send_q);
    }
}

/// Sorts sockets deterministically and deduplicates identical rows (e.g. `dup()`'d descriptors),
/// merging richer optional telemetry onto the retained entry.
pub(crate) fn sort_and_dedup_sockets(sockets: &mut Vec<ProcessSocket>) {
    sockets.sort_by(|a, b| {
        socket_state_rank(a.state)
            .cmp(&socket_state_rank(b.state))
            .then_with(|| a.state.cmp(&b.state))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
            .then_with(|| a.local_addr.cmp(&b.local_addr))
            .then_with(|| a.remote_addr.cmp(&b.remote_addr))
    });
    sockets.dedup_by(|dup, kept| {
        if kept.protocol == dup.protocol
            && kept.local_addr == dup.local_addr
            && kept.local_port == dup.local_port
            && kept.remote_addr == dup.remote_addr
            && kept.remote_port == dup.remote_port
            && kept.state == dup.state
        {
            kept.bytes_sent = kept.bytes_sent.max(dup.bytes_sent);
            kept.bytes_received = kept.bytes_received.max(dup.bytes_received);
            kept.rtt_us = kept.rtt_us.max(dup.rtt_us);
            kept.retransmits = kept.retransmits.max(dup.retransmits);
            kept.recv_queue_bytes = kept.recv_queue_bytes.max(dup.recv_queue_bytes);
            kept.send_queue_bytes = kept.send_queue_bytes.max(dup.send_queue_bytes);
            true
        } else {
            false
        }
    });
}

/// Aggregates named Unix domain sockets by `(state, path, peer_path)` and sorts deterministically.
///
/// Unnamed sockets (`path.is_none() && peer_path.is_none()`) and zero-count entries are dropped.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(crate) fn aggregate_unix_sockets(entries: Vec<ProcessUnixSocket>) -> Vec<ProcessUnixSocket> {
    let mut grouped: std::collections::HashMap<(SocketState, Option<String>, Option<String>), u32> =
        std::collections::HashMap::new();
    for entry in entries {
        if entry.count == 0 || (entry.path.is_none() && entry.peer_path.is_none()) {
            continue;
        }
        let key = (entry.state, entry.path, entry.peer_path);
        let slot = grouped.entry(key).or_insert(0);
        *slot = slot.saturating_add(entry.count);
    }
    let mut out: Vec<ProcessUnixSocket> = grouped
        .into_iter()
        .map(|((state, path, peer_path), count)| ProcessUnixSocket {
            path,
            peer_path,
            state,
            count,
        })
        .collect();
    out.sort_by(|a, b| {
        socket_state_rank(a.state)
            .cmp(&socket_state_rank(b.state))
            .then_with(|| a.state.cmp(&b.state))
            .then_with(|| a.path.is_none().cmp(&b.path.is_none()))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.peer_path.cmp(&b.peer_path))
    });
    out
}

/// Normalizes remote endpoints so listeners and unconnected sockets omit `0.0.0.0:0` / `[::]:0`.
fn normalize_remote(
    state: SocketState,
    addr: std::net::IpAddr,
    port: u16,
) -> (Option<std::net::IpAddr>, Option<u16>) {
    if state == SocketState::Listen || (port == 0 && addr.is_unspecified()) {
        (None, None)
    } else {
        (Some(addr), Some(port))
    }
}

/// Extracts the numeric inode from a Linux `/proc/<pid>/fd/*` symlink target like `socket:[12345]`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

/// Decodes an 8-hex-digit Linux `/proc/net/{tcp,udp}` IPv4 address stored in host byte order.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn decode_linux_ipv4_hex(hex: &str) -> Option<std::net::Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(std::net::Ipv4Addr::from(val.to_ne_bytes()))
}

/// Decodes a 32-hex-digit Linux `/proc/net/{tcp6,udp6}` IPv6 address (four host-order `u32` words).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn decode_linux_ipv6_hex(hex: &str) -> Option<std::net::Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    Some(std::net::Ipv6Addr::from(bytes))
}

#[cfg(any(target_os = "linux", test))]
fn map_linux_socket_state(proto: SocketProtocol, state_hex: &str, local_port: u16) -> SocketState {
    match state_hex {
        "01" => SocketState::Established,
        "02" => SocketState::SynSent,
        "03" => SocketState::SynRecv,
        "04" => SocketState::FinWait1,
        "05" => SocketState::FinWait2,
        "06" => SocketState::TimeWait,
        "07" => {
            if matches!(proto, SocketProtocol::Udp | SocketProtocol::Udp6) && local_port > 0 {
                SocketState::Bound
            } else {
                SocketState::Close
            }
        }
        "08" => SocketState::CloseWait,
        "09" => SocketState::LastAck,
        "0A" | "0a" => SocketState::Listen,
        "0B" | "0b" => SocketState::Closing,
        _ => SocketState::Other,
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_endpoint(token: &str, is_v6: bool) -> Option<(std::net::IpAddr, u16)> {
    let (addr_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let addr = if is_v6 {
        std::net::IpAddr::V6(decode_linux_ipv6_hex(addr_hex)?)
    } else {
        std::net::IpAddr::V4(decode_linux_ipv4_hex(addr_hex)?)
    };
    Some((addr, port))
}

/// Parses Linux `/proc/{pid}/net/*` column `tx_queue:rx_queue` hex byte counts.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_net_queues(token: &str) -> Option<(u32, u32)> {
    let (tx_hex, rx_hex) = token.split_once(':')?;
    let tx_q = u32::from_str_radix(tx_hex, 16).ok()?;
    let rx_q = u32::from_str_radix(rx_hex, 16).ok()?;
    Some((tx_q, rx_q))
}

/// Parses Linux `/proc/{pid}/net/{tcp,tcp6,udp,udp6}`, keeping only rows whose inode is in `inodes`
/// and returning `(inode, socket)` pairs with queue depths populated for non-listening sockets.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_net_with_inodes(
    content: &str,
    proto: SocketProtocol,
    inodes: &std::collections::HashSet<u64>,
) -> Vec<(u64, ProcessSocket)> {
    if inodes.is_empty() {
        return Vec::new();
    }
    let is_v6 = matches!(proto, SocketProtocol::Tcp6 | SocketProtocol::Udp6);
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_ascii_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if !inodes.contains(&inode) {
            continue;
        }
        let Some((local_addr, local_port)) = parse_linux_endpoint(cols[1], is_v6) else {
            continue;
        };
        let Some((rem_addr, rem_port)) = parse_linux_endpoint(cols[2], is_v6) else {
            continue;
        };
        let state = map_linux_socket_state(proto, cols[3], local_port);
        let (remote_addr, remote_port) = normalize_remote(state, rem_addr, rem_port);
        let mut sock = ProcessSocket {
            protocol: proto,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            ..Default::default()
        };
        if let Some((tx_q, rx_q)) = parse_linux_proc_net_queues(cols[4]) {
            apply_socket_queues(&mut sock, rx_q, tx_q);
        }
        out.push((inode, sock));
    }
    out
}

/// Parses Linux `/proc/{pid}/net/{tcp,tcp6,udp,udp6}`, keeping only rows whose inode is in `inodes`.
#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
pub(crate) fn parse_linux_proc_net(
    content: &str,
    proto: SocketProtocol,
    inodes: &std::collections::HashSet<u64>,
) -> Vec<ProcessSocket> {
    parse_linux_proc_net_with_inodes(content, proto, inodes)
        .into_iter()
        .map(|(_, s)| s)
        .collect()
}

/// Decodes a Linux `UNIX_DIAG_NAME` payload (filesystem path or abstract `@...` name).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn decode_linux_unix_name(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if raw[0] == 0 {
        let rest = &raw[1..];
        if rest.is_empty() {
            return None;
        }
        let mut bytes = Vec::with_capacity(rest.len() + 1);
        bytes.push(b'@');
        for &b in rest {
            bytes.push(if b == 0 { b'@' } else { b });
        }
        Some(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        let end = raw.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        if end == 0 {
            return None;
        }
        Some(String::from_utf8_lossy(&raw[..end]).into_owned())
    }
}

#[cfg(any(target_os = "linux", test))]
fn map_linux_unix_diag_state(state: u8, has_path: bool, has_peer: bool) -> SocketState {
    match state {
        1 => SocketState::Established,
        10 => SocketState::Listen,
        7 => {
            if has_peer {
                SocketState::Established
            } else if has_path {
                SocketState::Bound
            } else {
                SocketState::Close
            }
        }
        _ => SocketState::Other,
    }
}

/// Decoded `SOCK_DIAG_BY_FAMILY` (`AF_UNIX`) record returned by Linux `NETLINK_SOCK_DIAG`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxUnixDiagRecord {
    pub inode: u32,
    pub state: u8,
    pub name: Option<String>,
    pub peer_inode: Option<u32>,
}

/// Status returned after parsing a single `recv()` chunk from Linux `NETLINK_SOCK_DIAG`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetlinkChunkStatus {
    Continue,
    Done,
    Error,
}

/// Parses one `NETLINK_SOCK_DIAG` (`AF_UNIX`) response chunk into [`LinuxUnixDiagRecord`] entries.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_unix_diag_chunk(
    buf: &[u8],
    out: &mut Vec<LinuxUnixDiagRecord>,
) -> NetlinkChunkStatus {
    const NLMSG_HDRLEN: usize = 16;
    const NLMSG_NOOP: u16 = 1;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_DUMP_INTR: u16 = 0x0010;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const UNIX_DIAG_MSG_LEN: usize = 16;
    const UNIX_DIAG_NAME: u16 = 0;
    const UNIX_DIAG_PEER: u16 = 2;

    let mut off = 0usize;
    while off.saturating_add(NLMSG_HDRLEN) <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let nlmsg_flags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
        if nlmsg_len < NLMSG_HDRLEN || buf.len() - off < nlmsg_len {
            return NetlinkChunkStatus::Error;
        }
        if (nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
            return NetlinkChunkStatus::Error;
        }
        let msg_end = off + nlmsg_len;
        match nlmsg_type {
            NLMSG_NOOP => {}
            NLMSG_DONE => {
                if nlmsg_len >= NLMSG_HDRLEN + 4 {
                    let status = i32::from_ne_bytes([
                        buf[off + 16],
                        buf[off + 17],
                        buf[off + 18],
                        buf[off + 19],
                    ]);
                    if status != 0 {
                        return NetlinkChunkStatus::Error;
                    }
                } else if nlmsg_len > NLMSG_HDRLEN {
                    return NetlinkChunkStatus::Error;
                }
                return NetlinkChunkStatus::Done;
            }
            NLMSG_ERROR => {
                if nlmsg_len < NLMSG_HDRLEN + 4 {
                    return NetlinkChunkStatus::Error;
                }
                let err = i32::from_ne_bytes([
                    buf[off + 16],
                    buf[off + 17],
                    buf[off + 18],
                    buf[off + 19],
                ]);
                if err != 0 {
                    return NetlinkChunkStatus::Error;
                }
            }
            SOCK_DIAG_BY_FAMILY => {
                if nlmsg_len < NLMSG_HDRLEN + UNIX_DIAG_MSG_LEN {
                    return NetlinkChunkStatus::Error;
                }
                let state = buf[off + 18];
                let inode = u32::from_ne_bytes([
                    buf[off + 20],
                    buf[off + 21],
                    buf[off + 22],
                    buf[off + 23],
                ]);
                let mut name = None;
                let mut peer_inode = None;
                let mut aoff = off + NLMSG_HDRLEN + UNIX_DIAG_MSG_LEN;
                while aoff.saturating_add(4) <= msg_end {
                    let nla_len = u16::from_ne_bytes([buf[aoff], buf[aoff + 1]]) as usize;
                    let nla_type = u16::from_ne_bytes([buf[aoff + 2], buf[aoff + 3]]) & 0x3FFF;
                    if nla_len < 4 || msg_end - aoff < nla_len {
                        break;
                    }
                    let payload = &buf[aoff + 4..aoff + nla_len];
                    match nla_type {
                        UNIX_DIAG_NAME => name = decode_linux_unix_name(payload),
                        UNIX_DIAG_PEER if payload.len() >= 4 => {
                            let p = u32::from_ne_bytes([
                                payload[0], payload[1], payload[2], payload[3],
                            ]);
                            if p != 0 {
                                peer_inode = Some(p);
                            }
                        }
                        _ => {}
                    }
                    let aligned = (nla_len.saturating_add(3)) & !3;
                    if aligned == 0 || aligned > msg_end - aoff {
                        break;
                    }
                    aoff += aligned;
                }
                out.push(LinuxUnixDiagRecord {
                    inode,
                    state,
                    name,
                    peer_inode,
                });
            }
            _ => {}
        }
        let aligned = (nlmsg_len.saturating_add(3)) & !3;
        if aligned == 0 || aligned > buf.len() - off {
            break;
        }
        off += aligned;
    }
    NetlinkChunkStatus::Continue
}

/// Resolves process-owned Unix sockets and connected peer names from `NETLINK_SOCK_DIAG` records.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolve_linux_unix_diag(
    records: &[LinuxUnixDiagRecord],
    inodes: &std::collections::HashSet<u64>,
) -> (u32, Vec<ProcessUnixSocket>) {
    if inodes.is_empty() {
        return (0, Vec::new());
    }
    let mut name_by_ino: std::collections::HashMap<u32, &str> = std::collections::HashMap::new();
    for rec in records {
        if let Some(name) = rec.name.as_deref() {
            name_by_ino.entry(rec.inode).or_insert(name);
        }
    }
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for rec in records {
        if !inodes.contains(&u64::from(rec.inode)) || !seen.insert(rec.inode) {
            continue;
        }
        let path = rec.name.clone();
        let peer_path = rec
            .peer_inode
            .and_then(|p| name_by_ino.get(&p).map(|s| (*s).to_string()));
        if path.is_some() || peer_path.is_some() {
            let state = map_linux_unix_diag_state(rec.state, path.is_some(), peer_path.is_some());
            entries.push(ProcessUnixSocket {
                path,
                peer_path,
                state,
                count: 1,
            });
        }
    }
    (seen.len() as u32, aggregate_unix_sockets(entries))
}

/// Parses Linux `/proc/{pid}/net/unix`, returning `(unique_inode_count, named_entries)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_net_unix(
    content: &str,
    inodes: &std::collections::HashSet<u64>,
) -> (u32, Vec<ProcessUnixSocket>) {
    fn next_ascii_col<'a>(rest: &mut &'a str) -> Option<&'a str> {
        let s = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if s.is_empty() {
            *rest = s;
            return None;
        }
        let end = s.find(|c: char| c.is_ascii_whitespace()).unwrap_or(s.len());
        let col = &s[..end];
        *rest = &s[end..];
        Some(col)
    }

    if inodes.is_empty() {
        return (0, Vec::new());
    }
    let mut seen = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let mut rest = line;
        let Some(_num) = next_ascii_col(&mut rest) else {
            continue;
        };
        let Some(_ref_count) = next_ascii_col(&mut rest) else {
            continue;
        };
        let Some(_protocol) = next_ascii_col(&mut rest) else {
            continue;
        };
        let Some(flags) = next_ascii_col(&mut rest) else {
            continue;
        };
        let Some(_sock_type) = next_ascii_col(&mut rest) else {
            continue;
        };
        let Some(st) = next_ascii_col(&mut rest) else {
            continue;
        };
        let Some(inode_str) = next_ascii_col(&mut rest) else {
            continue;
        };
        let Ok(inode) = inode_str.parse::<u64>() else {
            continue;
        };
        if !inodes.contains(&inode) || !seen.insert(inode) {
            continue;
        }
        let path_raw = rest.trim();
        let path = (!path_raw.is_empty()).then(|| path_raw.to_string());
        let state = if u32::from_str_radix(flags, 16).unwrap_or(0) & 0x0001_0000 != 0 {
            SocketState::Listen
        } else {
            match st {
                "03" => SocketState::Established,
                "04" => SocketState::Closing,
                "01" => {
                    if path.is_some() {
                        SocketState::Bound
                    } else {
                        SocketState::Close
                    }
                }
                _ => SocketState::Other,
            }
        };
        if path.is_some() {
            entries.push(ProcessUnixSocket {
                path,
                peer_path: None,
                state,
                count: 1,
            });
        }
    }
    (seen.len() as u32, aggregate_unix_sockets(entries))
}

/// Counts unique Unix domain socket inodes in `/proc/{pid}/net/unix` matching `inodes`.
#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
pub(crate) fn count_linux_unix_sockets(
    content: &str,
    inodes: &std::collections::HashSet<u64>,
) -> u32 {
    parse_linux_proc_net_unix(content, inodes).0
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct UnixDiagReq {
    sdiag_family: u8,
    sdiag_protocol: u8,
    pad: u16,
    udiag_states: u32,
    udiag_ino: u32,
    udiag_show: u32,
    udiag_cookie: [u32; 2],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[allow(dead_code)]
struct UnixDiagMsg {
    udiag_family: u8,
    udiag_type: u8,
    udiag_state: u8,
    pad: u8,
    udiag_ino: u32,
    udiag_cookie: [u32; 2],
}

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[allow(dead_code)]
struct InetDiagReqV2 {
    sdiag_family: u8,
    sdiag_protocol: u8,
    idiag_ext: u8,
    pad: u8,
    idiag_states: u32,
    id: [u8; 48],
}

#[cfg(any(target_os = "linux", test))]
#[repr(C)]
#[allow(dead_code)]
struct InetDiagMsg {
    idiag_family: u8,
    idiag_state: u8,
    idiag_timer: u8,
    idiag_retrans: u8,
    id: [u8; 48],
    idiag_expires: u32,
    idiag_rqueue: u32,
    idiag_wqueue: u32,
    idiag_uid: u32,
    idiag_inode: u32,
}

/// Decoded per-socket TCP diagnostics from Linux `NETLINK_SOCK_DIAG`.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LinuxTcpDiagStats {
    pub bytes_sent: Option<u64>,
    pub bytes_received: Option<u64>,
    pub rtt_us: Option<u32>,
    pub retransmits: Option<u32>,
    pub recv_queue_bytes: u32,
    pub send_queue_bytes: u32,
}

/// Extracts `(bytes_sent, bytes_received, rtt_us, retransmits)` from a Linux `tcp_info` attribute.
///
/// Prefers `tcpi_bytes_sent` (offset 200, Linux 4.19+) over `tcpi_bytes_acked` (offset 120).
/// Returns `None` for `rtt_us` when zero (unmeasured).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_tcp_info(
    payload: &[u8],
) -> (Option<u64>, Option<u64>, Option<u32>, Option<u32>) {
    let rtt_us = (payload.len() >= 72)
        .then(|| u32::from_ne_bytes([payload[68], payload[69], payload[70], payload[71]]))
        .filter(|&v| v > 0);
    let retransmits = (payload.len() >= 104)
        .then(|| u32::from_ne_bytes([payload[100], payload[101], payload[102], payload[103]]));
    let bytes_sent = if payload.len() >= 208 {
        Some(u64::from_ne_bytes([
            payload[200],
            payload[201],
            payload[202],
            payload[203],
            payload[204],
            payload[205],
            payload[206],
            payload[207],
        ]))
    } else if payload.len() >= 128 {
        Some(u64::from_ne_bytes([
            payload[120],
            payload[121],
            payload[122],
            payload[123],
            payload[124],
            payload[125],
            payload[126],
            payload[127],
        ]))
    } else {
        None
    };
    let bytes_received = (payload.len() >= 136).then(|| {
        u64::from_ne_bytes([
            payload[128],
            payload[129],
            payload[130],
            payload[131],
            payload[132],
            payload[133],
            payload[134],
            payload[135],
        ])
    });
    (bytes_sent, bytes_received, rtt_us, retransmits)
}

/// Parses one `NETLINK_SOCK_DIAG` (`AF_INET`/`AF_INET6` `IPPROTO_TCP`) response chunk.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_inet_diag_chunk(
    buf: &[u8],
    out: &mut Vec<(u32, LinuxTcpDiagStats)>,
) -> NetlinkChunkStatus {
    const NLMSG_HDRLEN: usize = 16;
    const NLMSG_NOOP: u16 = 1;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_DUMP_INTR: u16 = 0x0010;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const INET_DIAG_MSG_LEN: usize = 72;
    const INET_DIAG_INFO: u16 = 2;
    const TCP_LISTEN: u8 = 10;

    let mut off = 0usize;
    while off.saturating_add(NLMSG_HDRLEN) <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let nlmsg_flags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
        if nlmsg_len < NLMSG_HDRLEN || buf.len() - off < nlmsg_len {
            return NetlinkChunkStatus::Error;
        }
        if (nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
            return NetlinkChunkStatus::Error;
        }
        let msg_end = off + nlmsg_len;
        match nlmsg_type {
            NLMSG_NOOP => {}
            NLMSG_DONE => {
                if nlmsg_len >= NLMSG_HDRLEN + 4 {
                    let status = i32::from_ne_bytes([
                        buf[off + 16],
                        buf[off + 17],
                        buf[off + 18],
                        buf[off + 19],
                    ]);
                    if status != 0 {
                        return NetlinkChunkStatus::Error;
                    }
                } else if nlmsg_len > NLMSG_HDRLEN {
                    return NetlinkChunkStatus::Error;
                }
                return NetlinkChunkStatus::Done;
            }
            NLMSG_ERROR => {
                if nlmsg_len < NLMSG_HDRLEN + 4 {
                    return NetlinkChunkStatus::Error;
                }
                let err = i32::from_ne_bytes([
                    buf[off + 16],
                    buf[off + 17],
                    buf[off + 18],
                    buf[off + 19],
                ]);
                if err != 0 {
                    return NetlinkChunkStatus::Error;
                }
            }
            SOCK_DIAG_BY_FAMILY => {
                if nlmsg_len < NLMSG_HDRLEN + INET_DIAG_MSG_LEN {
                    return NetlinkChunkStatus::Error;
                }
                let state = buf[off + 17];
                if state != TCP_LISTEN {
                    let recv_queue_bytes = u32::from_ne_bytes([
                        buf[off + 72],
                        buf[off + 73],
                        buf[off + 74],
                        buf[off + 75],
                    ]);
                    let send_queue_bytes = u32::from_ne_bytes([
                        buf[off + 76],
                        buf[off + 77],
                        buf[off + 78],
                        buf[off + 79],
                    ]);
                    let inode = u32::from_ne_bytes([
                        buf[off + 84],
                        buf[off + 85],
                        buf[off + 86],
                        buf[off + 87],
                    ]);
                    let mut stats = LinuxTcpDiagStats {
                        recv_queue_bytes,
                        send_queue_bytes,
                        ..Default::default()
                    };
                    let mut aoff = off + NLMSG_HDRLEN + INET_DIAG_MSG_LEN;
                    while aoff.saturating_add(4) <= msg_end {
                        let nla_len = u16::from_ne_bytes([buf[aoff], buf[aoff + 1]]) as usize;
                        let nla_type = u16::from_ne_bytes([buf[aoff + 2], buf[aoff + 3]]) & 0x3FFF;
                        if nla_len < 4 || msg_end - aoff < nla_len {
                            break;
                        }
                        if nla_type == INET_DIAG_INFO {
                            let payload = &buf[aoff + 4..aoff + nla_len];
                            let (bytes_sent, bytes_received, rtt_us, retransmits) =
                                parse_linux_tcp_info(payload);
                            stats.bytes_sent = bytes_sent;
                            stats.bytes_received = bytes_received;
                            stats.rtt_us = rtt_us;
                            stats.retransmits = retransmits;
                        }
                        let aligned = (nla_len.saturating_add(3)) & !3;
                        if aligned == 0 || aligned > msg_end - aoff {
                            break;
                        }
                        aoff += aligned;
                    }
                    out.push((inode, stats));
                }
            }
            _ => {}
        }
        let aligned = (nlmsg_len.saturating_add(3)) & !3;
        if aligned == 0 || aligned > buf.len() - off {
            break;
        }
        off += aligned;
    }
    NetlinkChunkStatus::Continue
}

/// Applies decoded `NETLINK_SOCK_DIAG` TCP telemetry onto matching non-listening TCP sockets.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn apply_linux_tcp_diag(
    entries: &mut [(u64, ProcessSocket)],
    diag: &std::collections::HashMap<u32, LinuxTcpDiagStats>,
) {
    if diag.is_empty() {
        return;
    }
    for (inode, sock) in entries {
        if !matches!(sock.protocol, SocketProtocol::Tcp | SocketProtocol::Tcp6)
            || sock.state == SocketState::Listen
        {
            continue;
        }
        if let Some(stats) = u32::try_from(*inode).ok().and_then(|ino| diag.get(&ino)) {
            sock.bytes_sent = stats.bytes_sent;
            sock.bytes_received = stats.bytes_received;
            sock.rtt_us = stats.rtt_us;
            sock.retransmits = stats.retransmits;
            sock.recv_queue_bytes = Some(stats.recv_queue_bytes);
            sock.send_queue_bytes = Some(stats.send_queue_bytes);
        }
    }
}

#[cfg(target_os = "linux")]
fn query_linux_tcp_diag_family(
    family: u8,
    wanted_inodes: &std::collections::HashSet<u64>,
    out: &mut std::collections::HashMap<u32, LinuxTcpDiagStats>,
) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const INET_DIAG_INFO: u8 = 2;
    const TCP_LISTEN: u32 = 10;
    const MAX_RECV_CHUNKS: usize = 1024;
    const MAX_RECORDS: usize = 131_072;

    // SAFETY: `socket` opens a new unprivileged netlink diag descriptor with `SOCK_CLOEXEC`.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if raw_fd < 0 {
        return;
    }
    // SAFETY: `raw_fd` is a newly created valid file descriptor with unique ownership.
    let sock = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 250_000,
    };
    // SAFETY: `tv` points to an initialized `libc::timeval` matching the passed option length.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return;
    }

    let mut req = [0u8; 72];
    let nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    let idiag_states = !(1u32 << TCP_LISTEN);
    req[0..4].copy_from_slice(&72u32.to_ne_bytes());
    req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    req[6..8].copy_from_slice(&nlmsg_flags.to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[12..16].copy_from_slice(&0u32.to_ne_bytes());
    req[16] = family;
    req[17] = libc::IPPROTO_TCP as u8;
    req[18] = 1u8 << (INET_DIAG_INFO - 1);
    req[19] = 0;
    req[20..24].copy_from_slice(&idiag_states.to_ne_bytes());

    let sent = loop {
        // SAFETY: `req` is a readable 72-byte buffer for the duration of `send`.
        let n = unsafe {
            libc::send(
                sock.as_raw_fd(),
                req.as_ptr().cast::<libc::c_void>(),
                req.len(),
                0,
            )
        };
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break n;
    };
    if sent != req.len() as isize {
        return;
    }

    let mut buf = vec![0u8; 65_536];
    let mut records = Vec::new();
    let mut done = false;
    for _ in 0..MAX_RECV_CHUNKS {
        let got = loop {
            // SAFETY: `buf` is a writable `buf.len()`-byte buffer for the duration of `recv`.
            let n = unsafe {
                libc::recv(
                    sock.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break n;
        };
        if got <= 0 {
            return;
        }
        match parse_linux_inet_diag_chunk(&buf[..got as usize], &mut records) {
            NetlinkChunkStatus::Continue => {
                if records.len() > MAX_RECORDS {
                    return;
                }
            }
            NetlinkChunkStatus::Done => {
                if records.len() > MAX_RECORDS {
                    return;
                }
                done = true;
                break;
            }
            NetlinkChunkStatus::Error => return,
        }
    }
    if done {
        for (inode, stats) in records {
            if wanted_inodes.contains(&u64::from(inode)) {
                out.insert(inode, stats);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn query_linux_tcp_diag_netlink(
    need_v4: bool,
    need_v6: bool,
    tcp_inodes: &std::collections::HashSet<u64>,
) -> std::collections::HashMap<u32, LinuxTcpDiagStats> {
    let mut out = std::collections::HashMap::new();
    if (!need_v4 && !need_v6)
        || tcp_inodes.is_empty()
        || !tcp_inodes.iter().all(|&ino| ino <= u64::from(u32::MAX))
    {
        return out;
    }
    if need_v4 {
        query_linux_tcp_diag_family(libc::AF_INET as u8, tcp_inodes, &mut out);
    }
    if need_v6 {
        query_linux_tcp_diag_family(libc::AF_INET6 as u8, tcp_inodes, &mut out);
    }
    out
}

#[cfg(target_os = "linux")]
fn is_same_linux_netns(proc_dir: &str) -> bool {
    match (
        std::fs::read_link(format!("{proc_dir}/ns/net")),
        std::fs::read_link("/proc/self/ns/net"),
    ) {
        (Ok(target), Ok(self_ns)) => target == self_ns,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn query_linux_unix_sockets_netlink(
    inodes: &std::collections::HashSet<u64>,
) -> Option<(u32, Vec<ProcessUnixSocket>)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const UDIAG_SHOW_NAME: u32 = 0x0000_0001;
    const UDIAG_SHOW_PEER: u32 = 0x0000_0004;
    const MAX_RECV_CHUNKS: usize = 1024;
    const MAX_RECORDS: usize = 131_072;

    if !inodes.iter().all(|&ino| ino <= u64::from(u32::MAX)) {
        return None;
    }

    // SAFETY: `socket` opens a new unprivileged netlink diag descriptor with `SOCK_CLOEXEC`.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    // SAFETY: `raw_fd` is a newly created valid file descriptor with unique ownership.
    let sock = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 250_000,
    };
    // SAFETY: `tv` points to an initialized `libc::timeval` matching the passed option length.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return None;
    }

    let diag_req = UnixDiagReq {
        sdiag_family: libc::AF_UNIX as u8,
        sdiag_protocol: 0,
        pad: 0,
        udiag_states: u32::MAX,
        udiag_ino: 0,
        udiag_show: UDIAG_SHOW_NAME | UDIAG_SHOW_PEER,
        udiag_cookie: [0, 0],
    };
    let mut req = [0u8; 40];
    let nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    req[0..4].copy_from_slice(&40u32.to_ne_bytes());
    req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    req[6..8].copy_from_slice(&nlmsg_flags.to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[12..16].copy_from_slice(&0u32.to_ne_bytes());
    req[16] = diag_req.sdiag_family;
    req[17] = diag_req.sdiag_protocol;
    req[18..20].copy_from_slice(&diag_req.pad.to_ne_bytes());
    req[20..24].copy_from_slice(&diag_req.udiag_states.to_ne_bytes());
    req[24..28].copy_from_slice(&diag_req.udiag_ino.to_ne_bytes());
    req[28..32].copy_from_slice(&diag_req.udiag_show.to_ne_bytes());
    req[32..36].copy_from_slice(&diag_req.udiag_cookie[0].to_ne_bytes());
    req[36..40].copy_from_slice(&diag_req.udiag_cookie[1].to_ne_bytes());

    let sent = loop {
        // SAFETY: `req` is a readable 40-byte buffer for the duration of `send`.
        let n = unsafe {
            libc::send(
                sock.as_raw_fd(),
                req.as_ptr().cast::<libc::c_void>(),
                req.len(),
                0,
            )
        };
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break n;
    };
    if sent != req.len() as isize {
        return None;
    }

    let mut buf = vec![0u8; 65_536];
    let mut records = Vec::new();
    let mut done = false;
    for _ in 0..MAX_RECV_CHUNKS {
        let got = loop {
            // SAFETY: `buf` is a writable `buf.len()`-byte buffer for the duration of `recv`.
            let n = unsafe {
                libc::recv(
                    sock.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break n;
        };
        if got <= 0 {
            return None;
        }
        match parse_linux_unix_diag_chunk(&buf[..got as usize], &mut records) {
            NetlinkChunkStatus::Continue => {
                if records.len() > MAX_RECORDS {
                    return None;
                }
            }
            NetlinkChunkStatus::Done => {
                if records.len() > MAX_RECORDS {
                    return None;
                }
                done = true;
                break;
            }
            NetlinkChunkStatus::Error => return None,
        }
    }
    done.then(|| resolve_linux_unix_diag(&records, inodes))
}

/// Decoded result of macOS `proc_pidinfo(..., PROC_PIDLISTFDS, ...)`.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacosFdListResult {
    Error,
    Empty,
    Bytes(usize),
}

/// Classifies a macOS `proc_pidinfo(..., PROC_PIDLISTFDS, ...)` return value and cleared `errno`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_macos_pidlistfds(ret: i32, errno: i32) -> MacosFdListResult {
    if ret < 0 {
        MacosFdListResult::Error
    } else if ret == 0 {
        if errno != 0 {
            MacosFdListResult::Error
        } else {
            MacosFdListResult::Empty
        }
    } else {
        MacosFdListResult::Bytes(ret as usize)
    }
}

/// Decodes a macOS `sockaddr_un` byte buffer (`sun_len`, `sun_family`, `sun_path`) into a path.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn decode_macos_sockaddr_un_path(raw: &[u8]) -> Option<String> {
    if raw.len() < 3 || raw[1] != 1 {
        return None;
    }
    let sun_len = raw[0] as usize;
    let max_end = if sun_len > 2 {
        sun_len.min(raw.len())
    } else {
        raw.len()
    };
    let tail = &raw[2..max_end];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

/// Decodes raw XNU `un_sockinfo` and socket flags into a [`ProcessUnixSocket`], if named.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn decode_macos_unix_socket_fields(
    soi_options: i16,
    soi_state: i16,
    unsi_conn_so: u64,
    unsi_conn_pcb: u64,
    unsi_addr: &[u8],
    unsi_caddr: &[u8],
) -> Option<ProcessUnixSocket> {
    const SO_ACCEPTCONN_MAC: i16 = 0x0002;
    const SS_ISCONNECTED_MAC: i16 = 0x0002;

    let path = decode_macos_sockaddr_un_path(unsi_addr);
    let peer_path = decode_macos_sockaddr_un_path(unsi_caddr);
    if path.is_none() && peer_path.is_none() {
        return None;
    }
    let state = if (soi_options & SO_ACCEPTCONN_MAC) != 0 {
        SocketState::Listen
    } else if (soi_state & SS_ISCONNECTED_MAC) != 0
        || unsi_conn_so != 0
        || unsi_conn_pcb != 0
        || peer_path.is_some()
    {
        SocketState::Established
    } else if path.is_some() {
        SocketState::Bound
    } else {
        SocketState::Close
    };
    Some(ProcessUnixSocket {
        path,
        peer_path,
        state,
        count: 1,
    })
}

/// Maps XNU `TSI_S_*` TCP socket states to [`SocketState`].
#[cfg(any(target_os = "macos", test))]
pub(crate) fn map_macos_tcp_state(tcpsi_state: i32) -> SocketState {
    match tcpsi_state {
        0 => SocketState::Close,
        1 => SocketState::Listen,
        2 => SocketState::SynSent,
        3 => SocketState::SynRecv,
        4 => SocketState::Established,
        5 => SocketState::CloseWait,
        6 => SocketState::FinWait1,
        7 => SocketState::Closing,
        8 => SocketState::LastAck,
        9 => SocketState::FinWait2,
        10 => SocketState::TimeWait,
        _ => SocketState::Other,
    }
}

/// Decodes raw XNU `socket_fdinfo` fields into a [`ProcessSocket`] for TCP and UDP sockets.
#[cfg(any(target_os = "macos", test))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_macos_socket_fields(
    soi_kind: i32,
    soi_family: i32,
    soi_protocol: i32,
    insi_vflag: u8,
    insi_lport: i32,
    insi_fport: i32,
    insi_laddr: [u8; 16],
    insi_faddr: [u8; 16],
    tcpsi_state: i32,
) -> Option<ProcessSocket> {
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;
    const AF_INET_MAC: i32 = 2;
    const AF_INET6_MAC: i32 = 30;
    const IPPROTO_UDP: i32 = 17;

    let is_tcp = match soi_kind {
        SOCKINFO_TCP => true,
        SOCKINFO_IN if soi_protocol == IPPROTO_UDP => false,
        _ => return None,
    };

    let is_v6 = if (insi_vflag & INI_IPV6) != 0 {
        true
    } else if (insi_vflag & INI_IPV4) != 0 {
        false
    } else if soi_family == AF_INET6_MAC {
        true
    } else if soi_family == AF_INET_MAC {
        false
    } else {
        return None;
    };

    let protocol = match (is_tcp, is_v6) {
        (true, false) => SocketProtocol::Tcp,
        (true, true) => SocketProtocol::Tcp6,
        (false, false) => SocketProtocol::Udp,
        (false, true) => SocketProtocol::Udp6,
    };
    let local_addr = if is_v6 {
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(insi_laddr))
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            insi_laddr[12],
            insi_laddr[13],
            insi_laddr[14],
            insi_laddr[15],
        ))
    };
    let raw_remote_addr = if is_v6 {
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(insi_faddr))
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            insi_faddr[12],
            insi_faddr[13],
            insi_faddr[14],
            insi_faddr[15],
        ))
    };
    let local_port = u16::from_be((insi_lport & 0xFFFF) as u16);
    let raw_remote_port = u16::from_be((insi_fport & 0xFFFF) as u16);
    let state = if is_tcp {
        map_macos_tcp_state(tcpsi_state)
    } else if raw_remote_port > 0 && !raw_remote_addr.is_unspecified() {
        SocketState::Established
    } else {
        SocketState::Bound
    };
    let (remote_addr, remote_port) = normalize_remote(state, raw_remote_addr, raw_remote_port);
    Some(ProcessSocket {
        protocol,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        state,
        ..Default::default()
    })
}

/// Maps Win32 `MIB_TCP_STATE_*` values to [`SocketState`].
#[cfg(any(target_os = "windows", test))]
pub(crate) fn map_windows_tcp_state(dw_state: u32) -> SocketState {
    match dw_state {
        1 | 12 => SocketState::Close,
        2 => SocketState::Listen,
        3 => SocketState::SynSent,
        4 => SocketState::SynRecv,
        5 => SocketState::Established,
        6 => SocketState::FinWait1,
        7 => SocketState::FinWait2,
        8 => SocketState::CloseWait,
        9 => SocketState::Closing,
        10 => SocketState::LastAck,
        11 => SocketState::TimeWait,
        _ => SocketState::Other,
    }
}

/// Decodes a Windows `MIB_TCPROW_OWNER_PID` entry into a [`ProcessSocket`].
#[cfg(any(target_os = "windows", test))]
pub(crate) fn decode_windows_tcp4_row(
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
) -> ProcessSocket {
    let state = map_windows_tcp_state(dw_state);
    let local_addr = std::net::IpAddr::V4(std::net::Ipv4Addr::from(dw_local_addr.to_ne_bytes()));
    let raw_remote_addr =
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(dw_remote_addr.to_ne_bytes()));
    let local_port = u16::from_be((dw_local_port & 0xFFFF) as u16);
    let raw_remote_port = u16::from_be((dw_remote_port & 0xFFFF) as u16);
    let (remote_addr, remote_port) = normalize_remote(state, raw_remote_addr, raw_remote_port);
    ProcessSocket {
        protocol: SocketProtocol::Tcp,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        state,
        ..Default::default()
    }
}

/// Decodes a Windows `MIB_TCP6ROW_OWNER_PID` entry into a [`ProcessSocket`].
#[cfg(any(target_os = "windows", test))]
pub(crate) fn decode_windows_tcp6_row(
    dw_state: u32,
    uc_local_addr: [u8; 16],
    dw_local_port: u32,
    uc_remote_addr: [u8; 16],
    dw_remote_port: u32,
) -> ProcessSocket {
    let state = map_windows_tcp_state(dw_state);
    let local_addr = std::net::IpAddr::V6(std::net::Ipv6Addr::from(uc_local_addr));
    let raw_remote_addr = std::net::IpAddr::V6(std::net::Ipv6Addr::from(uc_remote_addr));
    let local_port = u16::from_be((dw_local_port & 0xFFFF) as u16);
    let raw_remote_port = u16::from_be((dw_remote_port & 0xFFFF) as u16);
    let (remote_addr, remote_port) = normalize_remote(state, raw_remote_addr, raw_remote_port);
    ProcessSocket {
        protocol: SocketProtocol::Tcp6,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        state,
        ..Default::default()
    }
}

/// Decodes a Windows `MIB_UDPROW_OWNER_PID` entry into a [`ProcessSocket`].
#[cfg(any(target_os = "windows", test))]
pub(crate) fn decode_windows_udp4_row(dw_local_addr: u32, dw_local_port: u32) -> ProcessSocket {
    let local_addr = std::net::IpAddr::V4(std::net::Ipv4Addr::from(dw_local_addr.to_ne_bytes()));
    let local_port = u16::from_be((dw_local_port & 0xFFFF) as u16);
    ProcessSocket {
        protocol: SocketProtocol::Udp,
        local_addr,
        local_port,
        remote_addr: None,
        remote_port: None,
        state: SocketState::Bound,
        ..Default::default()
    }
}

/// Decodes a Windows `MIB_UDP6ROW_OWNER_PID` entry into a [`ProcessSocket`].
#[cfg(any(target_os = "windows", test))]
pub(crate) fn decode_windows_udp6_row(
    uc_local_addr: [u8; 16],
    dw_local_port: u32,
) -> ProcessSocket {
    let local_addr = std::net::IpAddr::V6(std::net::Ipv6Addr::from(uc_local_addr));
    let local_port = u16::from_be((dw_local_port & 0xFFFF) as u16);
    ProcessSocket {
        protocol: SocketProtocol::Udp6,
        local_addr,
        local_port,
        remote_addr: None,
        remote_port: None,
        state: SocketState::Bound,
        ..Default::default()
    }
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

/// Parses environment variables from a macOS `KERN_PROCARGS2` buffer into sorted [`ProcessEnvVar`] pairs.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_macos_kern_procargs2_env(raw: &[u8]) -> Option<Vec<ProcessEnvVar>> {
    if raw.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if argc <= 0 {
        return None;
    }
    let mut pos = 4usize;
    let exec_end = raw[pos..].iter().position(|&b| b == 0)?;
    pos += exec_end;
    while pos < raw.len() && raw[pos] == 0 {
        pos += 1;
    }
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
        pos = end.saturating_add(1);
    }
    if parsed_args != argc as usize {
        return None;
    }
    let mut vars = Vec::new();
    while pos < raw.len() {
        let end = raw[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| pos + rel)
            .unwrap_or(raw.len());
        if end == pos {
            break;
        }
        let entry = String::from_utf8_lossy(&raw[pos..end]);
        if let Some(var) = parse_env_entry(&entry) {
            vars.push(var);
        }
        pos = end.saturating_add(1);
    }
    sort_env_vars(&mut vars);
    Some(vars)
}

#[cfg(target_os = "linux")]
fn inspect_process_env_linux(
    pid: u32,
    expected_start_id: Option<u64>,
) -> Option<Vec<ProcessEnvVar>> {
    use std::io::Read;

    const MAX_ENV_BYTES: u64 = 2 * 1024 * 1024;
    if !is_valid_unix_pid(pid) {
        return None;
    }
    let start_id = read_linux_proc_starttime(pid)?;
    if let Some(expected) = expected_start_id {
        if start_id != expected {
            return None;
        }
    }
    let file = std::fs::File::open(format!("/proc/{pid}/environ")).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_ENV_BYTES).read_to_end(&mut raw).ok()?;
    if read_linux_proc_starttime(pid) != Some(start_id) {
        return None;
    }
    Some(parse_linux_environ(&raw))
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
    let (systemd_unit, container) = cgroup
        .as_deref()
        .map(parse_linux_cgroup_meta)
        .unwrap_or((None, None));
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
    let mut socket_inodes = std::collections::HashSet::new();
    let open_fds = std::fs::read_dir(format!("{proc_dir}/fd"))
        .ok()
        .map(|iter| {
            let mut count = 0u32;
            for entry in iter.filter_map(Result::ok) {
                count = count.saturating_add(1);
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    if let Some(inode) = parse_linux_socket_inode(&target.to_string_lossy()) {
                        socket_inodes.insert(inode);
                    }
                }
            }
            count
        });
    let sockets_readable = Some(open_fds.is_some());
    let (sockets, unix_sockets, unix_socket_entries) = if socket_inodes.is_empty() {
        (Vec::new(), open_fds.map(|_| 0), Vec::new())
    } else {
        let same_netns = is_same_linux_netns(&proc_dir);
        let read_net = |name: &str| {
            std::fs::read_to_string(format!("{proc_dir}/net/{name}"))
                .or_else(|_| std::fs::read_to_string(format!("/proc/net/{name}")))
                .ok()
        };
        let mut entries = Vec::new();
        for (name, proto) in [
            ("tcp", SocketProtocol::Tcp),
            ("tcp6", SocketProtocol::Tcp6),
            ("udp", SocketProtocol::Udp),
            ("udp6", SocketProtocol::Udp6),
        ] {
            if let Some(content) = read_net(name) {
                entries.extend(parse_linux_proc_net_with_inodes(
                    &content,
                    proto,
                    &socket_inodes,
                ));
            }
        }
        if same_netns {
            let mut tcp_inodes = std::collections::HashSet::new();
            let mut need_v4 = false;
            let mut need_v6 = false;
            for (inode, sock) in &entries {
                if sock.state == SocketState::Listen {
                    continue;
                }
                match sock.protocol {
                    SocketProtocol::Tcp => {
                        need_v4 = true;
                        tcp_inodes.insert(*inode);
                    }
                    SocketProtocol::Tcp6 => {
                        need_v6 = true;
                        tcp_inodes.insert(*inode);
                    }
                    SocketProtocol::Udp | SocketProtocol::Udp6 => {}
                }
            }
            if need_v4 || need_v6 {
                let diag = query_linux_tcp_diag_netlink(need_v4, need_v6, &tcp_inodes);
                apply_linux_tcp_diag(&mut entries, &diag);
            }
        }
        let mut socks: Vec<ProcessSocket> = entries.into_iter().map(|(_, s)| s).collect();
        sort_and_dedup_sockets(&mut socks);
        let unix_res = if same_netns {
            query_linux_unix_sockets_netlink(&socket_inodes)
        } else {
            None
        }
        .or_else(|| read_net("unix").map(|c| parse_linux_proc_net_unix(&c, &socket_inodes)));
        let (unix_count, unix_entries) = match unix_res {
            Some((count, entries)) => (Some(count), entries),
            None => (None, Vec::new()),
        };
        (socks, unix_count, unix_entries)
    };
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
        systemd_unit,
        container,
        wchan,
        seccomp: status.seccomp,
        tracer_pid: status.tracer_pid,
        env_count,
        sockets,
        unix_sockets,
        unix_socket_entries,
        sockets_readable,
    })
}

#[cfg(target_os = "macos")]
fn inspect_process_env_macos(
    pid: u32,
    expected_start_id: Option<u64>,
) -> Option<Vec<ProcessEnvVar>> {
    if !is_valid_unix_pid(pid) {
        return None;
    }
    crate::macos_ffi::inspect_proc_env_macos(pid as i32, expected_start_id)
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
        sockets: raw.sockets,
        unix_sockets: raw.unix_sockets,
        unix_socket_entries: raw.unix_socket_entries,
        sockets_readable: raw.sockets_readable,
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

/// Returns whether Linux `/proc/<pid>/io` is expected to be readable without triggering `EACCES`.
///
/// Non-dumpable processes owned by the current user still expose `/proc/<pid>` with the user's
/// UID while `/proc/<pid>/stat` is owned by root (`task_dump_owner`), so callers should pass
/// `dir_uid` from `/proc/<pid>` and a lazy `stat_uid` from `fstat` on the open `stat` file.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn should_read_linux_proc_io(
    my_euid: u32,
    dir_uid: Option<u32>,
    stat_uid: impl FnOnce() -> Option<u32>,
) -> bool {
    if my_euid == 0 {
        return true;
    }
    dir_uid == Some(my_euid) && stat_uid() == Some(my_euid)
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
    #[cfg(target_os = "linux")]
    path_buf: String,
    #[cfg(target_os = "linux")]
    stat_buf: Vec<u8>,
    #[cfg(target_os = "linux")]
    io_buf: Vec<u8>,
    #[cfg(target_os = "linux")]
    cmdline_buf: Vec<u8>,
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
                path_buf: String::with_capacity(64),
                stat_buf: Vec::with_capacity(1024),
                io_buf: Vec::with_capacity(1024),
                cmdline_buf: Vec::with_capacity(4096),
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
        use std::fmt::Write;
        use std::os::unix::fs::MetadataExt;

        let now = Instant::now();
        let elapsed_secs = self
            .prev_at
            .map(|p| now.saturating_duration_since(p).as_secs_f64())
            .unwrap_or(0.0);
        let boot_uptime = std::fs::File::open("/proc/uptime")
            .ok()
            .and_then(|mut f| {
                let n = crate::live::read_single_record_from_open(&mut f, &mut self.io_buf, 512)
                    .ok()?;
                String::from_utf8_lossy(&self.io_buf[..n])
                    .split_ascii_whitespace()
                    .next()?
                    .parse::<f64>()
                    .ok()
            })
            .unwrap_or(0.0) as u64;

        let Ok(entries) = std::fs::read_dir("/proc") else {
            self.prev_at = Some(now);
            return Vec::new();
        };

        // SAFETY: `geteuid(2)` is always safe and infallible.
        let my_euid = unsafe { libc::geteuid() };
        let cap = self.prev_samples.len();
        let mut out = Vec::with_capacity(cap);
        let mut next_samples = std::collections::HashMap::with_capacity(cap);
        let mut live_keys = std::collections::HashSet::with_capacity(cap);

        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name_s) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = name_s.parse::<u32>() else {
                continue;
            };
            self.path_buf.clear();
            let _ = write!(self.path_buf, "/proc/{pid}/stat");
            let Ok(mut stat_file) = std::fs::File::open(self.path_buf.as_str()) else {
                continue;
            };
            let Ok(stat_len) =
                crate::live::read_single_record_from_open(&mut stat_file, &mut self.stat_buf, 1024)
            else {
                continue;
            };
            if stat_len == 0 {
                continue;
            }
            let Some(parsed) =
                parse_linux_proc_stat(&String::from_utf8_lossy(&self.stat_buf[..stat_len]))
            else {
                continue;
            };

            let key = (pid, parsed.starttime_ticks);
            live_keys.insert(key);
            // Keep `/proc/<pid>` directory ownership for display UID; non-dumpable user processes
            // expose root-owned `/proc/<pid>/stat` under Linux `task_dump_owner`.
            let uid = entry.metadata().ok().map(|m| m.uid());
            let user = match uid {
                Some(u) => self
                    .user_cache
                    .entry(u)
                    .or_insert_with(|| lookup_pwuid_name(u).unwrap_or_else(|| u.to_string()))
                    .clone(),
                None => String::new(),
            };
            let cmdline = if let Some(cached) = self.cmdline_cache.get(&key) {
                cached.clone()
            } else {
                self.path_buf.clear();
                let _ = write!(self.path_buf, "/proc/{pid}/cmdline");
                let fresh = crate::live::read_pseudo_file_bytes(
                    self.path_buf.as_str(),
                    &mut self.cmdline_buf,
                    4096,
                )
                .ok()
                .map(|n| format_linux_cmdline(&self.cmdline_buf[..n]))
                .unwrap_or_default();
                self.cmdline_cache.insert(key, fresh.clone());
                fresh
            };

            let can_read_io = should_read_linux_proc_io(my_euid, uid, || {
                stat_file.metadata().ok().map(|m| m.uid())
            });
            let io_now = if can_read_io {
                self.path_buf.clear();
                let _ = write!(self.path_buf, "/proc/{pid}/io");
                std::fs::File::open(self.path_buf.as_str())
                    .ok()
                    .and_then(|mut f| {
                        let n = crate::live::read_single_record_from_open(
                            &mut f,
                            &mut self.io_buf,
                            1024,
                        )
                        .ok()?;
                        parse_linux_proc_io(&String::from_utf8_lossy(&self.io_buf[..n]))
                    })
            } else {
                None
            };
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
        let thread_counts = win_proc::query_process_thread_counts();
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
                #[cfg(target_os = "windows")]
                threads: thread_counts.get(&pid).copied().unwrap_or(0),
                #[cfg(not(target_os = "windows"))]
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
    fn parse_linux_cgroup_meta_extracts_units_and_containers() {
        assert_eq!(
            parse_linux_cgroup_meta(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-antigravity-8232.scope"
            ),
            (Some("app-antigravity-8232.scope".to_string()), None)
        );
        assert_eq!(
            parse_linux_cgroup_meta("/system.slice/sshd.service"),
            (Some("sshd.service".to_string()), None)
        );
        assert_eq!(
            parse_linux_cgroup_meta(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-12345.scope"
            ),
            (
                Some("app-flatpak-org.mozilla.firefox-12345.scope".to_string()),
                Some("flatpak:org.mozilla.firefox".to_string())
            )
        );
        assert_eq!(
            parse_linux_cgroup_meta(
                r"/user.slice/user-1000.slice/app-flatpak-com.foo\x2dbar.App-99.scope"
            )
            .1,
            Some("flatpak:com.foo-bar.App".to_string())
        );
        assert_eq!(
            parse_linux_cgroup_meta(
                "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-a1b2c3d4e5f678901234567890abcdef.scope/container"
            ),
            (
                Some("libpod-a1b2c3d4e5f678901234567890abcdef.scope".to_string()),
                Some("podman:a1b2c3d4e5f6".to_string())
            )
        );
        assert_eq!(
            parse_linux_cgroup_meta(
                "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-conmon-a1b2c3d4e5f678901234567890abcdef.scope"
            )
            .1,
            None
        );
        assert_eq!(
            parse_linux_cgroup_meta("/system.slice/docker-0123456789abcdef0123456789abcdef.scope")
                .1,
            Some("docker:0123456789ab".to_string())
        );
        assert_eq!(
            parse_linux_cgroup_meta("/docker/0123456789abcdef0123456789abcdef"),
            (None, Some("docker:0123456789ab".to_string()))
        );
        assert_eq!(
            parse_linux_cgroup_meta(
                "/kubepods.slice/kubepods-burstable.slice/cri-containerd-fedcba9876543210fedcba9876543210.scope"
            )
            .1,
            Some("containerd:fedcba987654".to_string())
        );
        assert_eq!(
            parse_linux_cgroup_meta(
                "/kubepods/burstable/pod1234/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .1,
            Some("k8s:0123456789ab".to_string())
        );
        assert_eq!(
            parse_linux_cgroup_meta("/machine.slice/systemd-nspawn@devbox.service/payload"),
            (
                Some("systemd-nspawn@devbox.service".to_string()),
                Some("nspawn:devbox".to_string())
            )
        );
        assert_eq!(
            parse_linux_cgroup_meta("/lxc.payload.web01/system.slice/nginx.service"),
            (
                Some("nginx.service".to_string()),
                Some("lxc:web01".to_string())
            )
        );
        assert_eq!(parse_linux_cgroup_meta("/lxc.monitor.web01"), (None, None));
        assert_eq!(
            parse_linux_cgroup_meta(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-1234.scope"
            )
            .1,
            Some("snap:firefox".to_string())
        );
        assert_eq!(parse_linux_cgroup_meta("/"), (None, None));
        assert_eq!(parse_linux_cgroup_meta("/custom/non-systemd"), (None, None));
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
            assert!(detail.unix_sockets.is_some());
        }
    }

    #[test]
    fn parse_env_helpers_handle_equals_empty_keys_and_truncation() {
        assert_eq!(
            parse_env_entry("KEY=a=b=c"),
            Some(ProcessEnvVar {
                key: "KEY".to_string(),
                value: "a=b=c".to_string(),
            })
        );
        assert_eq!(
            parse_env_entry("EMPTY="),
            Some(ProcessEnvVar {
                key: "EMPTY".to_string(),
                value: String::new(),
            })
        );
        assert_eq!(parse_env_entry("=C:=C:\\"), None);
        assert_eq!(parse_env_entry("=no_key"), None);
        assert_eq!(parse_env_entry("NO_EQUALS"), None);

        let raw = b"Z_VAR=last\0=BAD=1\0A_VAR=1=2\0EMPTY=\0MALFORMED\0\0";
        let vars = parse_linux_environ(raw);
        assert_eq!(
            vars,
            vec![
                ProcessEnvVar {
                    key: "A_VAR".to_string(),
                    value: "1=2".to_string(),
                },
                ProcessEnvVar {
                    key: "EMPTY".to_string(),
                    value: String::new(),
                },
                ProcessEnvVar {
                    key: "Z_VAR".to_string(),
                    value: "last".to_string(),
                },
            ]
        );

        let mut mac_buf = Vec::new();
        mac_buf.extend_from_slice(&2i32.to_ne_bytes());
        mac_buf.extend_from_slice(b"/usr/bin/demo\0\0");
        mac_buf.extend_from_slice(b"/usr/bin/demo\0--arg\0");
        mac_buf.extend_from_slice(b"Z=2\0=SKIP=1\0A=x=y\0\0");
        let mac_vars = parse_macos_kern_procargs2_env(&mac_buf).expect("valid procargs2 env");
        assert_eq!(
            mac_vars,
            vec![
                ProcessEnvVar {
                    key: "A".to_string(),
                    value: "x=y".to_string(),
                },
                ProcessEnvVar {
                    key: "Z".to_string(),
                    value: "2".to_string(),
                },
            ]
        );

        let mut empty_env = Vec::new();
        empty_env.extend_from_slice(&1i32.to_ne_bytes());
        empty_env.extend_from_slice(b"/bin/true\0/bin/true\0\0");
        assert_eq!(parse_macos_kern_procargs2_env(&empty_env), Some(Vec::new()));

        let mut trunc = Vec::new();
        trunc.extend_from_slice(&3i32.to_ne_bytes());
        trunc.extend_from_slice(b"/bin/a\0/bin/a\0");
        assert_eq!(parse_macos_kern_procargs2_env(&trunc), None);
        assert_eq!(parse_macos_kern_procargs2_env(&[]), None);
    }

    #[test]
    fn linux_socket_parsers_decode_addresses_states_and_unix_counts() {
        assert_eq!(parse_linux_socket_inode("socket:[12345]"), Some(12345));
        assert_eq!(parse_linux_socket_inode("pipe:[12345]"), None);
        assert_eq!(parse_linux_socket_inode("socket:[bad]"), None);

        #[cfg(target_endian = "little")]
        {
            assert_eq!(
                decode_linux_ipv4_hex("0100007F"),
                Some(std::net::Ipv4Addr::new(127, 0, 0, 1))
            );
            assert_eq!(
                decode_linux_ipv4_hex("50010A0A"),
                Some(std::net::Ipv4Addr::new(10, 10, 1, 80))
            );
            assert_eq!(
                decode_linux_ipv6_hex("00000000000000000000000001000000"),
                Some(std::net::Ipv6Addr::LOCALHOST)
            );
            assert_eq!(
                decode_linux_ipv6_hex("B80D0120000000000000000001000000"),
                Some("2001:db8::1".parse().unwrap())
            );
        }
        assert_eq!(decode_linux_ipv4_hex("1234"), None);
        assert_eq!(decode_linux_ipv6_hex("1234"), None);

        let tcp_table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 100 1 0 100 0 0 10 0
   1: 50010A0A:C350 01010101:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 200 1 0 100 0 0 10 0
   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 999 1 0 100 0 0 10 0
";
        let udp_table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 0100007F:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 300 2 0 0
   1: 50010A0A:AE1B 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 400 2 0 0
";
        let inodes: std::collections::HashSet<u64> =
            [100, 200, 300, 400, 500].into_iter().collect();
        let mut socks = parse_linux_proc_net(tcp_table, SocketProtocol::Tcp, &inodes);
        socks.extend(parse_linux_proc_net(
            udp_table,
            SocketProtocol::Udp,
            &inodes,
        ));
        sort_and_dedup_sockets(&mut socks);

        #[cfg(target_endian = "little")]
        {
            assert_eq!(socks.len(), 4);
            assert_eq!(socks[0].state, SocketState::Listen);
            assert_eq!(socks[0].local_port, 8080);
            assert_eq!(socks[0].remote_addr, None);
            assert_eq!(socks[0].remote_port, None);
            assert_eq!(socks[1].state, SocketState::Established);
            assert_eq!(socks[1].protocol, SocketProtocol::Tcp);
            assert_eq!(socks[1].local_port, 50000);
            assert_eq!(socks[1].remote_port, Some(443));
            assert_eq!(socks[2].state, SocketState::Established);
            assert_eq!(socks[2].protocol, SocketProtocol::Udp);
            assert_eq!(socks[2].remote_port, Some(53));
            assert_eq!(socks[3].state, SocketState::Bound);
            assert_eq!(socks[3].protocol, SocketProtocol::Udp);
            assert_eq!(socks[3].local_port, 5353);
            assert_eq!(socks[3].remote_port, None);
        }

        let unix_table = "\
Num       RefCount Protocol Flags    Type St Inode Path
0000000000000001: 00000003 00000000 00000000 0001 03 500 /run/test.sock
0000000000000002: 00000003 00000000 00000000 0001 03 500 /run/test.sock
0000000000000003: 00000003 00000000 00000000 0001 03 888 /run/other.sock
";
        assert_eq!(count_linux_unix_sockets(unix_table, &inodes), 1);
    }

    #[test]
    fn macos_and_windows_socket_decoders_and_dedup_work() {
        let mut v4_local = [0u8; 16];
        v4_local[12..16].copy_from_slice(&[127, 0, 0, 1]);
        let mut v6_local = [0u8; 16];
        v6_local[15] = 1;
        let mut v6_remote = [0u8; 16];
        v6_remote[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        v6_remote[15] = 1;

        let tcp_listen = decode_macos_socket_fields(
            2,
            2,
            6,
            0x1,
            i32::from(8080u16.to_be()),
            i32::from(1234u16.to_be()),
            v4_local,
            [0u8; 16],
            1, // TSI_S_LISTEN
        )
        .expect("tcp4 listen");
        assert_eq!(tcp_listen.protocol, SocketProtocol::Tcp);
        assert_eq!(tcp_listen.state, SocketState::Listen);
        assert_eq!(tcp_listen.local_port, 8080);
        assert_eq!(tcp_listen.remote_port, None);

        let tcp6_est = decode_macos_socket_fields(
            2,
            30,
            6,
            0x2,
            i32::from(51234u16.to_be()),
            i32::from(443u16.to_be()),
            v6_local,
            v6_remote,
            4, // TSI_S_ESTABLISHED
        )
        .expect("tcp6 established");
        assert_eq!(tcp6_est.protocol, SocketProtocol::Tcp6);
        assert_eq!(tcp6_est.state, SocketState::Established);
        assert_eq!(tcp6_est.remote_port, Some(443));

        let udp4_bound = decode_macos_socket_fields(
            1,
            2,
            17,
            0x1,
            i32::from(5353u16.to_be()),
            0,
            v4_local,
            [0u8; 16],
            0,
        )
        .expect("udp4 bound");
        assert_eq!(udp4_bound.protocol, SocketProtocol::Udp);
        assert_eq!(udp4_bound.state, SocketState::Bound);
        assert_eq!(udp4_bound.remote_port, None);

        let udp6_conn = decode_macos_socket_fields(
            1,
            30,
            17,
            0x2,
            i32::from(55000u16.to_be()),
            i32::from(53u16.to_be()),
            v6_local,
            v6_remote,
            0,
        )
        .expect("udp6 connected");
        assert_eq!(udp6_conn.protocol, SocketProtocol::Udp6);
        assert_eq!(udp6_conn.state, SocketState::Established);
        assert_eq!(udp6_conn.remote_port, Some(53));

        // Non-INET / unix socket kind ignored by TCP/UDP decoder.
        assert_eq!(
            decode_macos_socket_fields(3, 1, 0, 0, 0, 0, [0; 16], [0; 16], 0),
            None
        );

        let win_listen = decode_windows_tcp4_row(
            2, // MIB_TCP_STATE_LISTEN
            u32::from_ne_bytes([127, 0, 0, 1]),
            u32::from(8080u16.to_be()),
            u32::from_ne_bytes([10, 0, 0, 9]),
            u32::from(54321u16.to_be()),
        );
        assert_eq!(win_listen.state, SocketState::Listen);
        assert_eq!(win_listen.remote_addr, None);
        assert_eq!(win_listen.remote_port, None);

        let win_tcp6 = decode_windows_tcp6_row(
            5, // MIB_TCP_STATE_ESTAB
            v6_local,
            u32::from(50000u16.to_be()),
            v6_remote,
            u32::from(443u16.to_be()),
        );
        assert_eq!(win_tcp6.protocol, SocketProtocol::Tcp6);
        assert_eq!(win_tcp6.state, SocketState::Established);
        assert_eq!(win_tcp6.remote_port, Some(443));

        let win_udp4 = decode_windows_udp4_row(
            u32::from_ne_bytes([127, 0, 0, 1]),
            u32::from(5353u16.to_be()),
        );
        assert_eq!(win_udp4.protocol, SocketProtocol::Udp);
        assert_eq!(win_udp4.state, SocketState::Bound);

        let win_udp6 = decode_windows_udp6_row(v6_local, u32::from(5354u16.to_be()));
        assert_eq!(win_udp6.protocol, SocketProtocol::Udp6);
        assert_eq!(win_udp6.local_port, 5354);

        let mut list = vec![
            win_udp4.clone(),
            win_tcp6.clone(),
            win_listen.clone(),
            win_listen.clone(),
        ];
        sort_and_dedup_sockets(&mut list);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].state, SocketState::Listen);
        assert_eq!(list[1].state, SocketState::Established);
        assert_eq!(list[2].state, SocketState::Bound);

        // Backwards compatibility: older ProcessDetail payloads without sockets/unix_sockets
        // still deserialize cleanly via `#[serde(default)]`.
        struct LegacyDetailMap<'a> {
            fields: &'a [(&'static str, u64)],
            idx: usize,
        }
        impl<'de> serde::de::MapAccess<'de> for LegacyDetailMap<'_> {
            type Error = serde::de::value::Error;
            fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: K,
            ) -> Result<Option<K::Value>, Self::Error> {
                if let Some(&(k, _)) = self.fields.get(self.idx) {
                    Ok(Some(
                        seed.deserialize(serde::de::value::StrDeserializer::new(k))?,
                    ))
                } else {
                    Ok(None)
                }
            }
            fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: V,
            ) -> Result<V::Value, Self::Error> {
                let &(_, v) = &self.fields[self.idx];
                self.idx += 1;
                if self.fields[self.idx - 1].0 == "exe_deleted" {
                    seed.deserialize(serde::de::value::BoolDeserializer::new(v != 0))
                } else {
                    seed.deserialize(serde::de::value::U64Deserializer::new(v))
                }
            }
        }
        struct LegacyDetailDe(&'static [(&'static str, u64)]);
        impl<'de> serde::Deserializer<'de> for LegacyDetailDe {
            type Error = serde::de::value::Error;
            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                visitor.visit_map(LegacyDetailMap {
                    fields: self.0,
                    idx: 0,
                })
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }
        let legacy = ProcessDetail::deserialize(LegacyDetailDe(&[
            ("pid", 1),
            ("ppid", 0),
            ("start_id", 10),
            ("exe_deleted", 0),
        ]))
        .expect("legacy ProcessDetail deserialization");
        assert_eq!(legacy.pid, 1);
        assert_eq!(legacy.start_id, 10);
        assert!(legacy.sockets.is_empty());
        assert_eq!(legacy.unix_sockets, None);
        assert!(legacy.unix_socket_entries.is_empty());
        assert_eq!(legacy.sockets_readable, None);

        // Backwards compatibility: older ProcessSocket payloads without diag/queue fields
        // still deserialize cleanly with all six optional fields defaulting to `None`.
        struct LegacySocketMap<'a> {
            fields: &'a [(&'static str, &'static str)],
            idx: usize,
        }
        impl<'de> serde::de::MapAccess<'de> for LegacySocketMap<'_> {
            type Error = serde::de::value::Error;
            fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: K,
            ) -> Result<Option<K::Value>, Self::Error> {
                if let Some(&(k, _)) = self.fields.get(self.idx) {
                    Ok(Some(
                        seed.deserialize(serde::de::value::StrDeserializer::new(k))?,
                    ))
                } else {
                    Ok(None)
                }
            }
            fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: V,
            ) -> Result<V::Value, Self::Error> {
                let &(k, v) = &self.fields[self.idx];
                self.idx += 1;
                match k {
                    "local_port" => {
                        seed.deserialize(serde::de::value::U16Deserializer::new(v.parse().unwrap()))
                    }
                    "remote_addr" | "remote_port" => {
                        seed.deserialize(serde::de::value::UnitDeserializer::new())
                    }
                    _ => seed.deserialize(serde::de::value::StrDeserializer::new(v)),
                }
            }
        }
        struct LegacySocketDe(&'static [(&'static str, &'static str)]);
        impl<'de> serde::Deserializer<'de> for LegacySocketDe {
            type Error = serde::de::value::Error;
            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                visitor.visit_map(LegacySocketMap {
                    fields: self.0,
                    idx: 0,
                })
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }
        let legacy_sock = ProcessSocket::deserialize(LegacySocketDe(&[
            ("protocol", "Tcp"),
            ("local_addr", "127.0.0.1"),
            ("local_port", "8080"),
            ("remote_addr", ""),
            ("remote_port", ""),
            ("state", "Listen"),
        ]))
        .expect("legacy ProcessSocket deserialization");
        assert_eq!(legacy_sock.protocol, SocketProtocol::Tcp);
        assert_eq!(legacy_sock.local_port, 8080);
        assert_eq!(legacy_sock.state, SocketState::Listen);
        assert_eq!(legacy_sock.bytes_sent, None);
        assert_eq!(legacy_sock.bytes_received, None);
        assert_eq!(legacy_sock.rtt_us, None);
        assert_eq!(legacy_sock.retransmits, None);
        assert_eq!(legacy_sock.recv_queue_bytes, None);
        assert_eq!(legacy_sock.send_queue_bytes, None);
    }

    #[test]
    fn classify_macos_pidlistfds_distinguishes_empty_from_error() {
        assert_eq!(classify_macos_pidlistfds(-1, 0), MacosFdListResult::Error);
        assert_eq!(classify_macos_pidlistfds(0, 1), MacosFdListResult::Error);
        assert_eq!(classify_macos_pidlistfds(0, 0), MacosFdListResult::Empty);
        assert_eq!(
            classify_macos_pidlistfds(24, 0),
            MacosFdListResult::Bytes(24)
        );
    }

    #[test]
    fn linux_inet_diag_struct_layouts_match_kernel_abi() {
        assert_eq!(std::mem::size_of::<InetDiagReqV2>(), 56);
        assert_eq!(std::mem::offset_of!(InetDiagReqV2, sdiag_family), 0);
        assert_eq!(std::mem::offset_of!(InetDiagReqV2, sdiag_protocol), 1);
        assert_eq!(std::mem::offset_of!(InetDiagReqV2, idiag_ext), 2);
        assert_eq!(std::mem::offset_of!(InetDiagReqV2, idiag_states), 4);
        assert_eq!(std::mem::offset_of!(InetDiagReqV2, id), 8);

        assert_eq!(std::mem::size_of::<InetDiagMsg>(), 72);
        assert_eq!(std::mem::offset_of!(InetDiagMsg, idiag_family), 0);
        assert_eq!(std::mem::offset_of!(InetDiagMsg, idiag_state), 1);
        assert_eq!(std::mem::offset_of!(InetDiagMsg, id), 4);
        assert_eq!(std::mem::offset_of!(InetDiagMsg, idiag_expires), 52);
        assert_eq!(std::mem::offset_of!(InetDiagMsg, idiag_rqueue), 56);
        assert_eq!(std::mem::offset_of!(InetDiagMsg, idiag_wqueue), 60);
        assert_eq!(std::mem::offset_of!(InetDiagMsg, idiag_uid), 64);
        assert_eq!(std::mem::offset_of!(InetDiagMsg, idiag_inode), 68);
    }

    #[test]
    fn linux_tcp_info_and_inet_diag_chunk_parsers_decode_stats_and_skip_listen() {
        fn push_nlmsg(out: &mut Vec<u8>, nlmsg_type: u16, nlmsg_flags: u16, payload: &[u8]) {
            let nlmsg_len = 16 + payload.len();
            let aligned = (nlmsg_len + 3) & !3;
            out.extend_from_slice(&(nlmsg_len as u32).to_ne_bytes());
            out.extend_from_slice(&nlmsg_type.to_ne_bytes());
            out.extend_from_slice(&nlmsg_flags.to_ne_bytes());
            out.extend_from_slice(&1u32.to_ne_bytes());
            out.extend_from_slice(&0u32.to_ne_bytes());
            out.extend_from_slice(payload);
            out.resize(out.len() + (aligned - nlmsg_len), 0);
        }
        fn push_nla(out: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
            let nla_len = 4 + payload.len();
            let aligned = (nla_len + 3) & !3;
            out.extend_from_slice(&(nla_len as u16).to_ne_bytes());
            out.extend_from_slice(&nla_type.to_ne_bytes());
            out.extend_from_slice(payload);
            out.resize(out.len() + (aligned - nla_len), 0);
        }
        fn make_diag_payload(
            state: u8,
            rqueue: u32,
            wqueue: u32,
            inode: u32,
            info: Option<&[u8]>,
        ) -> Vec<u8> {
            let mut p = vec![0u8; 72];
            p[0] = 2; // AF_INET
            p[1] = state;
            p[56..60].copy_from_slice(&rqueue.to_ne_bytes());
            p[60..64].copy_from_slice(&wqueue.to_ne_bytes());
            p[68..72].copy_from_slice(&inode.to_ne_bytes());
            if let Some(ti) = info {
                push_nla(&mut p, 2, ti); // INET_DIAG_INFO
            }
            p
        }

        // Full 280-byte tcp_info prefers tcpi_bytes_sent (offset 200) over tcpi_bytes_acked (120).
        let mut ti_full = vec![0u8; 280];
        ti_full[68..72].copy_from_slice(&12_345u32.to_ne_bytes());
        ti_full[100..104].copy_from_slice(&7u32.to_ne_bytes());
        ti_full[120..128].copy_from_slice(&1_000u64.to_ne_bytes());
        ti_full[128..136].copy_from_slice(&2_000u64.to_ne_bytes());
        ti_full[200..208].copy_from_slice(&1_234u64.to_ne_bytes());
        assert_eq!(
            parse_linux_tcp_info(&ti_full),
            (Some(1_234), Some(2_000), Some(12_345), Some(7))
        );

        // Older 160-byte tcp_info falls back to tcpi_bytes_acked and treats rtt == 0 as None.
        let mut ti_old = vec![0u8; 160];
        ti_old[68..72].copy_from_slice(&0u32.to_ne_bytes());
        ti_old[100..104].copy_from_slice(&2u32.to_ne_bytes());
        ti_old[120..128].copy_from_slice(&500u64.to_ne_bytes());
        ti_old[128..136].copy_from_slice(&900u64.to_ne_bytes());
        assert_eq!(
            parse_linux_tcp_info(&ti_old),
            (Some(500), Some(900), None, Some(2))
        );

        // Minimal 104-byte tcp_info yields only rtt/retransmits.
        let mut ti_min = vec![0u8; 104];
        ti_min[68..72].copy_from_slice(&420u32.to_ne_bytes());
        ti_min[100..104].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(
            parse_linux_tcp_info(&ti_min),
            (None, None, Some(420), Some(1))
        );

        let mut chunk = Vec::new();
        // TCP_LISTEN (10) must be skipped.
        push_nlmsg(
            &mut chunk,
            20,
            0,
            &make_diag_payload(10, 0, 4096, 100, Some(&ti_full)),
        );
        // TCP_ESTABLISHED (1) with full tcp_info.
        push_nlmsg(
            &mut chunk,
            20,
            0,
            &make_diag_payload(1, 16, 32, 200, Some(&ti_full)),
        );
        // TCP_TIME_WAIT (6) without INET_DIAG_INFO keeps queues with None counters.
        push_nlmsg(&mut chunk, 20, 0, &make_diag_payload(6, 4, 8, 300, None));
        push_nlmsg(&mut chunk, 3, 0, &0i32.to_ne_bytes()); // NLMSG_DONE ok

        let mut recs = Vec::new();
        assert_eq!(
            parse_linux_inet_diag_chunk(&chunk, &mut recs),
            NetlinkChunkStatus::Done
        );
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].0, 200);
        assert_eq!(
            recs[0].1,
            LinuxTcpDiagStats {
                bytes_sent: Some(1_234),
                bytes_received: Some(2_000),
                rtt_us: Some(12_345),
                retransmits: Some(7),
                recv_queue_bytes: 16,
                send_queue_bytes: 32,
            }
        );
        assert_eq!(recs[1].0, 300);
        assert_eq!(
            recs[1].1,
            LinuxTcpDiagStats {
                bytes_sent: None,
                bytes_received: None,
                rtt_us: None,
                retransmits: None,
                recv_queue_bytes: 4,
                send_queue_bytes: 8,
            }
        );

        // NLM_F_DUMP_INTR and nonzero NLMSG_DONE status return Error.
        let mut intr = Vec::new();
        push_nlmsg(
            &mut intr,
            20,
            0x0010,
            &make_diag_payload(1, 0, 0, 200, None),
        );
        assert_eq!(
            parse_linux_inet_diag_chunk(&intr, &mut Vec::new()),
            NetlinkChunkStatus::Error
        );
        let mut done_err = Vec::new();
        push_nlmsg(&mut done_err, 3, 0, &(-5i32).to_ne_bytes());
        assert_eq!(
            parse_linux_inet_diag_chunk(&done_err, &mut Vec::new()),
            NetlinkChunkStatus::Error
        );

        // apply_linux_tcp_diag enriches TCP/TCP6 non-Listen sockets while leaving Listen/UDP intact.
        let diag_map: std::collections::HashMap<u32, LinuxTcpDiagStats> =
            recs.into_iter().collect();
        let mut entries = vec![
            (
                200,
                ProcessSocket {
                    protocol: SocketProtocol::Tcp,
                    state: SocketState::Established,
                    ..Default::default()
                },
            ),
            (
                200,
                ProcessSocket {
                    protocol: SocketProtocol::Tcp6,
                    state: SocketState::Listen,
                    ..Default::default()
                },
            ),
            (
                200,
                ProcessSocket {
                    protocol: SocketProtocol::Udp,
                    state: SocketState::Bound,
                    recv_queue_bytes: Some(12),
                    send_queue_bytes: Some(24),
                    ..Default::default()
                },
            ),
            (
                300,
                ProcessSocket {
                    protocol: SocketProtocol::Tcp6,
                    state: SocketState::TimeWait,
                    ..Default::default()
                },
            ),
        ];
        apply_linux_tcp_diag(&mut entries, &diag_map);
        assert_eq!(entries[0].1.bytes_sent, Some(1_234));
        assert_eq!(entries[0].1.bytes_received, Some(2_000));
        assert_eq!(entries[0].1.rtt_us, Some(12_345));
        assert_eq!(entries[0].1.retransmits, Some(7));
        assert_eq!(entries[0].1.recv_queue_bytes, Some(16));
        assert_eq!(entries[0].1.send_queue_bytes, Some(32));
        // Listen socket untouched.
        assert_eq!(entries[1].1.bytes_sent, None);
        assert_eq!(entries[1].1.recv_queue_bytes, None);
        assert_eq!(entries[1].1.send_queue_bytes, None);
        // UDP socket untouched.
        assert_eq!(entries[2].1.bytes_sent, None);
        assert_eq!(entries[2].1.recv_queue_bytes, Some(12));
        assert_eq!(entries[2].1.send_queue_bytes, Some(24));
        // TIME_WAIT gets queues only.
        assert_eq!(entries[3].1.bytes_sent, None);
        assert_eq!(entries[3].1.recv_queue_bytes, Some(4));
        assert_eq!(entries[3].1.send_queue_bytes, Some(8));
    }

    #[test]
    fn linux_proc_net_parses_queues_and_skips_listen() {
        assert_eq!(
            parse_linux_proc_net_queues("0000002A:00000010"),
            Some((42, 16))
        );
        assert_eq!(parse_linux_proc_net_queues("invalid"), None);

        let tcp_table = "\
  sl  local_address rem_address   st tx_queue:rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00001000:00000005 00:00000000 00000000  1000        0 100 1 0 100 0 0 10 0
   1: 50010A0A:C350 01010101:01BB 01 00000020:00000010 00:00000000 00000000  1000        0 200 1 0 100 0 0 10 0
";
        let udp_table = "\
  sl  local_address rem_address   st tx_queue:rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 0100007F:14E9 00000000:0000 07 00000004:00000008 00:00000000 00000000  1000        0 300 2 0 0
";
        let inodes: std::collections::HashSet<u64> = [100, 200, 300].into_iter().collect();
        let tcp = parse_linux_proc_net_with_inodes(tcp_table, SocketProtocol::Tcp, &inodes);
        assert_eq!(tcp.len(), 2);
        assert_eq!(tcp[0].1.state, SocketState::Listen);
        assert_eq!(tcp[0].1.recv_queue_bytes, None);
        assert_eq!(tcp[0].1.send_queue_bytes, None);
        assert_eq!(tcp[1].1.state, SocketState::Established);
        assert_eq!(tcp[1].1.send_queue_bytes, Some(0x20));
        assert_eq!(tcp[1].1.recv_queue_bytes, Some(0x10));

        let udp = parse_linux_proc_net_with_inodes(udp_table, SocketProtocol::Udp, &inodes);
        assert_eq!(udp.len(), 1);
        assert_eq!(udp[0].1.state, SocketState::Bound);
        assert_eq!(udp[0].1.send_queue_bytes, Some(4));
        assert_eq!(udp[0].1.recv_queue_bytes, Some(8));
    }

    #[test]
    fn sort_and_dedup_sockets_merges_richer_telemetry() {
        let bare = ProcessSocket {
            protocol: SocketProtocol::Tcp,
            local_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            local_port: 50000,
            remote_addr: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            remote_port: Some(443),
            state: SocketState::Established,
            ..Default::default()
        };
        let rich = ProcessSocket {
            bytes_sent: Some(128),
            bytes_received: Some(256),
            rtt_us: Some(500),
            retransmits: Some(1),
            recv_queue_bytes: Some(16),
            send_queue_bytes: Some(32),
            ..bare.clone()
        };
        let mid = ProcessSocket {
            bytes_sent: Some(512),
            recv_queue_bytes: Some(0),
            ..bare.clone()
        };
        let mut list = vec![bare, rich, mid];
        sort_and_dedup_sockets(&mut list);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].bytes_sent, Some(512));
        assert_eq!(list[0].bytes_received, Some(256));
        assert_eq!(list[0].rtt_us, Some(500));
        assert_eq!(list[0].retransmits, Some(1));
        assert_eq!(list[0].recv_queue_bytes, Some(16));
        assert_eq!(list[0].send_queue_bytes, Some(32));
    }

    #[test]
    fn linux_unix_diag_parser_and_peer_resolution_work() {
        fn push_nlmsg(out: &mut Vec<u8>, nlmsg_type: u16, payload: &[u8]) {
            let nlmsg_len = 16 + payload.len();
            let aligned = (nlmsg_len + 3) & !3;
            out.extend_from_slice(&(nlmsg_len as u32).to_ne_bytes());
            out.extend_from_slice(&nlmsg_type.to_ne_bytes());
            out.extend_from_slice(&0u16.to_ne_bytes());
            out.extend_from_slice(&1u32.to_ne_bytes());
            out.extend_from_slice(&0u32.to_ne_bytes());
            out.extend_from_slice(payload);
            out.resize(out.len() + (aligned - nlmsg_len), 0);
        }
        fn push_nla(out: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
            let nla_len = 4 + payload.len();
            let aligned = (nla_len + 3) & !3;
            out.extend_from_slice(&(nla_len as u16).to_ne_bytes());
            out.extend_from_slice(&nla_type.to_ne_bytes());
            out.extend_from_slice(payload);
            out.resize(out.len() + (aligned - nla_len), 0);
        }
        fn unix_diag_payload(
            inode: u32,
            state: u8,
            name: Option<&[u8]>,
            peer: Option<u32>,
        ) -> Vec<u8> {
            let mut p = vec![
                1, // AF_UNIX
                1, // SOCK_STREAM
                state, 0, // pad
            ];
            p.extend_from_slice(&inode.to_ne_bytes());
            p.extend_from_slice(&[0u8; 8]); // cookie
            if let Some(n) = name {
                push_nla(&mut p, 0, n); // UNIX_DIAG_NAME
            }
            if let Some(peer_ino) = peer {
                push_nla(&mut p, 2, &peer_ino.to_ne_bytes()); // UNIX_DIAG_PEER
            }
            p
        }

        let mut chunk = Vec::new();
        // Zero-errno NLMSG_ERROR is an ACK and should continue parsing.
        push_nlmsg(&mut chunk, 2, &0i32.to_ne_bytes());
        // Server listener (abstract socket with NLA alignment padding).
        push_nlmsg(
            &mut chunk,
            20,
            &unix_diag_payload(10, 10, Some(b"\x00/tmp/.X11-unix/X0"), None),
        );
        // Two accepted server sockets sharing the same filesystem path.
        push_nlmsg(
            &mut chunk,
            20,
            &unix_diag_payload(11, 1, Some(b"/run/user/1000/bus\0"), Some(200)),
        );
        push_nlmsg(
            &mut chunk,
            20,
            &unix_diag_payload(12, 1, Some(b"/run/user/1000/bus\0"), Some(201)),
        );
        // Client socket (no local name) connected to a peer owned by another process (inode 99).
        push_nlmsg(&mut chunk, 20, &unix_diag_payload(13, 1, None, Some(99)));
        push_nlmsg(
            &mut chunk,
            20,
            &unix_diag_payload(99, 1, Some(b"/run/user/1000/wayland-0\0"), Some(13)),
        );
        // Bound unconnected DGRAM socket.
        push_nlmsg(
            &mut chunk,
            20,
            &unix_diag_payload(14, 7, Some(b"/tmp/dgram.sock\0"), None),
        );
        // Unnamed socketpair (peer also unnamed).
        push_nlmsg(&mut chunk, 20, &unix_diag_payload(15, 1, None, Some(16)));
        push_nlmsg(&mut chunk, 20, &unix_diag_payload(16, 1, None, Some(15)));
        push_nlmsg(&mut chunk, 3, &[]); // NLMSG_DONE

        let mut records = Vec::new();
        assert_eq!(
            parse_linux_unix_diag_chunk(&chunk, &mut records),
            NetlinkChunkStatus::Done
        );
        assert_eq!(records.len(), 8);

        let inodes: std::collections::HashSet<u64> =
            [10, 11, 12, 13, 14, 15, 16].into_iter().collect();
        let (total, entries) = resolve_linux_unix_diag(&records, &inodes);
        assert_eq!(total, 7);
        assert_eq!(
            entries,
            vec![
                ProcessUnixSocket {
                    path: Some("@/tmp/.X11-unix/X0".to_string()),
                    peer_path: None,
                    state: SocketState::Listen,
                    count: 1,
                },
                ProcessUnixSocket {
                    path: Some("/run/user/1000/bus".to_string()),
                    peer_path: None,
                    state: SocketState::Established,
                    count: 2,
                },
                ProcessUnixSocket {
                    path: None,
                    peer_path: Some("/run/user/1000/wayland-0".to_string()),
                    state: SocketState::Established,
                    count: 1,
                },
                ProcessUnixSocket {
                    path: Some("/tmp/dgram.sock".to_string()),
                    peer_path: None,
                    state: SocketState::Bound,
                    count: 1,
                },
            ]
        );

        // Negative NLMSG_ERROR, failing/truncated NLMSG_DONE, NLM_F_DUMP_INTR, and truncated
        // headers report Error so callers fall back to /proc/<pid>/net/unix.
        let mut err_chunk = Vec::new();
        push_nlmsg(&mut err_chunk, 2, &(-libc_like_eperm()).to_ne_bytes());
        assert_eq!(
            parse_linux_unix_diag_chunk(&err_chunk, &mut Vec::new()),
            NetlinkChunkStatus::Error
        );
        let mut done_ok_chunk = Vec::new();
        push_nlmsg(&mut done_ok_chunk, 3, &0i32.to_ne_bytes());
        assert_eq!(
            parse_linux_unix_diag_chunk(&done_ok_chunk, &mut Vec::new()),
            NetlinkChunkStatus::Done
        );
        let mut done_err_chunk = Vec::new();
        push_nlmsg(&mut done_err_chunk, 3, &(-libc_like_eperm()).to_ne_bytes());
        assert_eq!(
            parse_linux_unix_diag_chunk(&done_err_chunk, &mut Vec::new()),
            NetlinkChunkStatus::Error
        );
        let mut done_trunc_chunk = Vec::new();
        push_nlmsg(&mut done_trunc_chunk, 3, &[0u8; 2]);
        assert_eq!(
            parse_linux_unix_diag_chunk(&done_trunc_chunk, &mut Vec::new()),
            NetlinkChunkStatus::Error
        );
        let mut dump_intr_chunk = Vec::new();
        push_nlmsg(&mut dump_intr_chunk, 3, &[]);
        dump_intr_chunk[6..8].copy_from_slice(&0x0010u16.to_ne_bytes());
        assert_eq!(
            parse_linux_unix_diag_chunk(&dump_intr_chunk, &mut Vec::new()),
            NetlinkChunkStatus::Error
        );
        let trunc = [40u8, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_linux_unix_diag_chunk(&trunc, &mut Vec::new()),
            NetlinkChunkStatus::Error
        );
        assert_eq!(decode_linux_unix_name(b""), None);
        assert_eq!(decode_linux_unix_name(b"\x00"), None);
        assert_eq!(
            decode_linux_unix_name(b"\x00foo\x00bar").as_deref(),
            Some("@foo@bar")
        );

        fn libc_like_eperm() -> i32 {
            1
        }
    }

    #[test]
    fn linux_proc_net_unix_parser_handles_flags_spaces_and_unnamed() {
        let unix_table = "\
Num       RefCount Protocol Flags    Type St Inode Path
0000000000000001: 00000002 00000000 00010000 0001 01 100 /tmp/my app/test.sock
0000000000000002: 00000003 00000000 00000000 0001 03 101 @/tmp/.X11-unix/X0
0000000000000003: 00000003 00000000 00000000 0001 03 101 @/tmp/.X11-unix/X0
0000000000000004: 00000003 00000000 00000000 0001 03 102 @/tmp/.X11-unix/X0
0000000000000005: 00000002 00000000 00000000 0002 01 103 /run/dgram.sock
0000000000000006: 00000003 00000000 00000000 0001 03 104
0000000000000007: 00000002 00000000 00010000 0001 01 999 /run/other.sock
";
        let inodes: std::collections::HashSet<u64> =
            [100, 101, 102, 103, 104].into_iter().collect();
        let (count, entries) = parse_linux_proc_net_unix(unix_table, &inodes);
        assert_eq!(count, 5);
        assert_eq!(
            entries,
            vec![
                ProcessUnixSocket {
                    path: Some("/tmp/my app/test.sock".to_string()),
                    peer_path: None,
                    state: SocketState::Listen,
                    count: 1,
                },
                ProcessUnixSocket {
                    path: Some("@/tmp/.X11-unix/X0".to_string()),
                    peer_path: None,
                    state: SocketState::Established,
                    count: 2,
                },
                ProcessUnixSocket {
                    path: Some("/run/dgram.sock".to_string()),
                    peer_path: None,
                    state: SocketState::Bound,
                    count: 1,
                },
            ]
        );
    }

    #[test]
    fn macos_unix_socket_decoder_handles_listen_client_and_unnamed() {
        fn make_sockaddr_un(path: &str) -> [u8; 255] {
            let mut buf = [0u8; 255];
            let b = path.as_bytes();
            let n = b.len().min(buf.len() - 3);
            buf[0] = (n + 2) as u8;
            buf[1] = 1; // AF_UNIX on macOS
            buf[2..2 + n].copy_from_slice(&b[..n]);
            buf
        }

        let empty = [0u8; 255];
        let srv_addr = make_sockaddr_un("/tmp/app.sock");
        let cli_addr = make_sockaddr_un("/tmp/cli.sock");

        let listen = decode_macos_unix_socket_fields(0x0002, 0, 0, 0, &srv_addr, &empty)
            .expect("listen unix socket");
        assert_eq!(listen.state, SocketState::Listen);
        assert_eq!(listen.path.as_deref(), Some("/tmp/app.sock"));
        assert_eq!(listen.peer_path, None);

        let accepted = decode_macos_unix_socket_fields(0, 0x0002, 42, 99, &srv_addr, &empty)
            .expect("accepted server unix socket");
        assert_eq!(accepted.state, SocketState::Established);
        assert_eq!(accepted.path.as_deref(), Some("/tmp/app.sock"));
        assert_eq!(accepted.peer_path, None);

        let client = decode_macos_unix_socket_fields(0, 0x0002, 43, 100, &empty, &srv_addr)
            .expect("client unix socket");
        assert_eq!(client.state, SocketState::Established);
        assert_eq!(client.path, None);
        assert_eq!(client.peer_path.as_deref(), Some("/tmp/app.sock"));

        let dual = decode_macos_unix_socket_fields(0, 0x0002, 44, 101, &cli_addr, &srv_addr)
            .expect("dual-named unix socket");
        assert_eq!(dual.state, SocketState::Established);
        assert_eq!(dual.path.as_deref(), Some("/tmp/cli.sock"));
        assert_eq!(dual.peer_path.as_deref(), Some("/tmp/app.sock"));

        let bound = decode_macos_unix_socket_fields(0, 0, 0, 0, &cli_addr, &empty)
            .expect("bound dgram unix socket");
        assert_eq!(bound.state, SocketState::Bound);
        assert_eq!(bound.path.as_deref(), Some("/tmp/cli.sock"));

        assert_eq!(
            decode_macos_unix_socket_fields(0, 0x0002, 45, 102, &empty, &empty),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_unix_diag_ffi_struct_layouts_match_uapi() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<UnixDiagReq>(), 24);
        assert_eq!(offset_of!(UnixDiagReq, udiag_states), 4);
        assert_eq!(offset_of!(UnixDiagReq, udiag_ino), 8);
        assert_eq!(offset_of!(UnixDiagReq, udiag_show), 12);
        assert_eq!(offset_of!(UnixDiagReq, udiag_cookie), 16);
        assert_eq!(size_of::<UnixDiagMsg>(), 16);
        assert_eq!(offset_of!(UnixDiagMsg, udiag_state), 2);
        assert_eq!(offset_of!(UnixDiagMsg, udiag_ino), 4);
        assert_eq!(offset_of!(UnixDiagMsg, udiag_cookie), 8);
    }

    #[test]
    fn inspect_process_env_finds_self_and_guards_pid_reuse() {
        let mut collector = crate::live::LiveCollector::new();
        let snap = collector.sample_masked(crate::live::LiveMask::PROCESSES);
        let procs = snap.processes.expect("processes requested");
        let own_pid = std::process::id();
        let own = procs
            .iter()
            .find(|p| p.pid == own_pid)
            .expect("current test process present");

        let vars = inspect_process_env(own_pid, Some(own.start_id)).expect("inspect own env");
        if let Some((sample_key, sample_val)) =
            std::env::vars().find(|(k, _)| !k.is_empty() && !k.starts_with('='))
        {
            assert!(
                vars.iter()
                    .any(|v| v.key == sample_key && v.value == sample_val),
                "expected env var {sample_key:?} in inspect_process_env output"
            );
        }
        assert_eq!(
            inspect_process_env(own_pid, Some(own.start_id.wrapping_add(1))),
            None
        );
        assert_eq!(inspect_process_env(0, None), None);
    }

    #[test]
    fn inspect_process_detects_live_loopback_sockets() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tcp listener");
        let listen_port = listener.local_addr().expect("listener addr").port();
        let mut client =
            std::net::TcpStream::connect(("127.0.0.1", listen_port)).expect("connect tcp");
        let (mut server, _peer) = listener.accept().expect("accept tcp");
        let payload = b"tach-diag-probe-payload";
        client.write_all(payload).expect("write loopback payload");
        let mut received = vec![0u8; payload.len()];
        server
            .read_exact(&mut received)
            .expect("read loopback payload");
        assert_eq!(received.as_slice(), payload);

        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let udp_port = udp.local_addr().expect("udp addr").port();

        let mut collector = crate::live::LiveCollector::new();
        let snap = collector.sample_masked(crate::live::LiveMask::PROCESSES);
        let procs = snap.processes.expect("processes requested");
        let own_pid = std::process::id();
        let own = procs
            .iter()
            .find(|p| p.pid == own_pid)
            .expect("current test process present");
        let detail = inspect_process(own_pid, Some(own.start_id)).expect("inspect self");
        assert_eq!(detail.sockets_readable, Some(true));

        let listen_sock = detail
            .sockets
            .iter()
            .find(|s| {
                s.protocol == SocketProtocol::Tcp
                    && s.local_port == listen_port
                    && s.state == SocketState::Listen
                    && s.remote_port.is_none()
            })
            .unwrap_or_else(|| {
                panic!(
                    "expected listening TCP socket on port {listen_port}, got: {:?}",
                    detail.sockets
                )
            });
        assert_eq!(listen_sock.bytes_sent, None);
        assert_eq!(listen_sock.bytes_received, None);
        assert_eq!(listen_sock.rtt_us, None);
        assert_eq!(listen_sock.retransmits, None);
        assert_eq!(listen_sock.recv_queue_bytes, None);
        assert_eq!(listen_sock.send_queue_bytes, None);

        let est_socks: Vec<_> = detail
            .sockets
            .iter()
            .filter(|s| {
                s.protocol == SocketProtocol::Tcp
                    && s.state == SocketState::Established
                    && (s.local_port == listen_port || s.remote_port == Some(listen_port))
            })
            .collect();
        assert!(
            !est_socks.is_empty(),
            "expected established TCP socket for port {listen_port}, got: {:?}",
            detail.sockets
        );
        #[cfg(target_os = "linux")]
        {
            assert!(
                est_socks
                    .iter()
                    .any(|s| s.bytes_sent.is_some_and(|b| b >= payload.len() as u64)),
                "expected TCP bytes_sent >= {}, got: {est_socks:?}",
                payload.len()
            );
            assert!(
                est_socks
                    .iter()
                    .any(|s| s.bytes_received.is_some_and(|b| b >= payload.len() as u64)),
                "expected TCP bytes_received >= {}, got: {est_socks:?}",
                payload.len()
            );
            assert!(
                est_socks.iter().all(|s| s.retransmits.is_some()
                    && s.recv_queue_bytes.is_some()
                    && s.send_queue_bytes.is_some()),
                "expected retransmits and queue fields on established TCP sockets: {est_socks:?}"
            );
        }
        assert!(
            detail.sockets.iter().any(|s| {
                s.protocol == SocketProtocol::Udp
                    && s.local_port == udp_port
                    && s.state == SocketState::Bound
            }),
            "expected bound UDP socket on port {udp_port}, got: {:?}",
            detail.sockets
        );
        drop(client);
    }

    #[cfg(unix)]
    #[test]
    fn inspect_process_detects_live_unix_sockets() {
        use std::os::unix::net::{UnixListener, UnixStream};

        struct RemoveOnDrop(std::path::PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let sock_path = std::env::temp_dir().join(format!(
            "retch-sysinfo-unix-{}-{nanos}.sock",
            std::process::id()
        ));
        let _guard = RemoveOnDrop(sock_path.clone());
        let listener = UnixListener::bind(&sock_path).expect("bind unix listener");
        let client = UnixStream::connect(&sock_path).expect("connect unix stream");
        let (_server, _peer) = listener.accept().expect("accept unix stream");
        let (_pair_a, _pair_b) = UnixStream::pair().expect("create unnamed unix pair");

        let mut collector = crate::live::LiveCollector::new();
        let snap = collector.sample_masked(crate::live::LiveMask::PROCESSES);
        let procs = snap.processes.expect("processes requested");
        let own_pid = std::process::id();
        let own = procs
            .iter()
            .find(|p| p.pid == own_pid)
            .expect("current test process present");
        let detail = inspect_process(own_pid, Some(own.start_id)).expect("inspect self");
        let sock_str = sock_path.to_string_lossy().into_owned();

        let total = detail.unix_sockets.expect("unix socket count present");
        assert!(total >= 5, "expected >= 5 unix sockets, got {total}");
        assert!(
            detail.unix_socket_entries.iter().any(|e| {
                e.state == SocketState::Listen
                    && e.path.as_deref() == Some(sock_str.as_str())
                    && e.count >= 1
            }),
            "expected listening unix socket {sock_str}, got: {:?}",
            detail.unix_socket_entries
        );
        assert!(
            detail.unix_socket_entries.iter().any(|e| {
                e.state == SocketState::Established
                    && e.path.as_deref() == Some(sock_str.as_str())
                    && e.count >= 1
            }),
            "expected accepted server unix socket {sock_str}, got: {:?}",
            detail.unix_socket_entries
        );
        assert!(
            detail.unix_socket_entries.iter().any(|e| {
                e.state == SocketState::Established
                    && e.path.is_none()
                    && e.peer_path.as_deref() == Some(sock_str.as_str())
                    && e.count >= 1
            }),
            "expected client unix socket connected to {sock_str}, got: {:?}",
            detail.unix_socket_entries
        );
        assert!(
            detail
                .unix_socket_entries
                .iter()
                .all(|e| e.path.is_some() || e.peer_path.is_some()),
            "unnamed sockets must be excluded from unix_socket_entries: {:?}",
            detail.unix_socket_entries
        );
        let named_count: u32 = detail.unix_socket_entries.iter().map(|e| e.count).sum();
        assert!(
            total > named_count,
            "expected unnamed sockets to keep total ({total}) > named_count ({named_count})"
        );
        drop(client);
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
        assert_eq!(std::mem::size_of::<win_proc::MibTcpRowOwnerPid>(), 24);
        assert_eq!(
            std::mem::offset_of!(win_proc::MibTcpRowOwnerPid, dw_owning_pid),
            20
        );
        assert_eq!(std::mem::size_of::<win_proc::MibTcp6RowOwnerPid>(), 56);
        assert_eq!(
            std::mem::offset_of!(win_proc::MibTcp6RowOwnerPid, dw_state),
            48
        );
        assert_eq!(
            std::mem::offset_of!(win_proc::MibTcp6RowOwnerPid, dw_owning_pid),
            52
        );
        assert_eq!(std::mem::size_of::<win_proc::MibUdpRowOwnerPid>(), 12);
        assert_eq!(
            std::mem::offset_of!(win_proc::MibUdpRowOwnerPid, dw_owning_pid),
            8
        );
        assert_eq!(std::mem::size_of::<win_proc::MibUdp6RowOwnerPid>(), 28);
        assert_eq!(
            std::mem::offset_of!(win_proc::MibUdp6RowOwnerPid, dw_owning_pid),
            24
        );
    }

    #[test]
    fn should_read_linux_proc_io_gates_by_euid_and_dumpable_stat_uid() {
        // Root always reads without inspecting stat UID.
        assert!(should_read_linux_proc_io(0, None, || {
            panic!("stat_uid closure must not run for root")
        }));
        assert!(should_read_linux_proc_io(0, Some(1000), || {
            panic!("stat_uid closure must not run for root")
        }));

        // Other-user and unknown dir UIDs short-circuit before calling stat_uid.
        assert!(!should_read_linux_proc_io(1000, None, || {
            panic!("stat_uid closure must not run when dir_uid is None")
        }));
        assert!(!should_read_linux_proc_io(1000, Some(0), || {
            panic!("stat_uid closure must not run for another user")
        }));

        // Non-dumpable process owned by euid has root-owned /proc/<pid>/stat -> skip io.
        assert!(!should_read_linux_proc_io(1000, Some(1000), || Some(0)));
        assert!(!should_read_linux_proc_io(1000, Some(1000), || None));

        // Dumpable process owned by euid passes both checks.
        assert!(should_read_linux_proc_io(1000, Some(1000), || Some(1000)));
    }

    #[test]
    fn process_entry32w_layout_matches_win32_abi() {
        let usz = std::mem::size_of::<usize>();
        assert_eq!(
            std::mem::size_of::<ProcessEntry32W>(),
            if usz == 8 { 568 } else { 556 }
        );
        assert_eq!(std::mem::offset_of!(ProcessEntry32W, th32_process_id), 8);
        assert_eq!(
            std::mem::offset_of!(ProcessEntry32W, cnt_threads),
            if usz == 8 { 28 } else { 20 }
        );
        assert_eq!(
            std::mem::offset_of!(ProcessEntry32W, sz_exe_file),
            if usz == 8 { 44 } else { 36 }
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_live_telemetry_populates_cpu_memory_and_threads() {
        let my_pid = std::process::id();
        let counts = win_proc::query_process_thread_counts();
        let my_threads = counts
            .get(&my_pid)
            .copied()
            .expect("current PID must appear in Toolhelp32 snapshot");
        assert!(my_threads >= 1);

        let mut collector = crate::live::LiveCollector::new();
        let mask = crate::live::LiveMask::CPU
            | crate::live::LiveMask::MEMORY
            | crate::live::LiveMask::PROCESSES;
        let s1 = collector.sample_masked(mask);
        std::thread::sleep(std::time::Duration::from_millis(120));
        let s2 = collector.sample_masked(mask);

        for snap in [&s1, &s2] {
            let cpu = snap.cpu.as_ref().expect("cpu snapshot present");
            assert!(cpu.total.user_pct.is_some());
            assert!(cpu.total.system_pct.is_some());
            assert!(cpu.total.irq_pct.is_some());
            assert!(cpu.total.softirq_pct.is_some());
            assert_eq!(cpu.total.nice_pct, None);
            assert_eq!(cpu.total.iowait_pct, None);
            assert_eq!(cpu.total.steal_pct, None);

            let mem = snap.memory.as_ref().expect("memory snapshot present");
            assert!(mem.cached_bytes.is_some());
            assert!(mem.free_bytes <= mem.available_bytes);
            assert_eq!(mem.app_bytes, None);
            assert_eq!(mem.wired_bytes, None);
            assert_eq!(mem.compressed_bytes, None);
        }

        let procs = s2.processes.as_ref().expect("process list present");
        let me = procs
            .iter()
            .find(|p| p.pid == my_pid)
            .expect("current PID present in LiveCollector snapshot");
        assert!(me.threads >= 1);
    }
}
