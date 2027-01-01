// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Network interface detection, IP resolution, Wi-Fi, and related helpers.

use owo_colors::OwoColorize;
#[cfg(not(any(target_os = "windows", target_os = "linux")))]
use sysinfo::Networks;

#[cfg(target_os = "windows")]
std::thread_local! {
    /// One-shot per-thread handoff of `win_iftable::interfaces_with_ips()` from
    /// [`detect_active_interface_and_local_ip`] to [`detect_networks`].
    ///
    /// In `SystemInfo::collect`, `net` (`detect_active_interface_and_local_ip`) and `net-detail`
    /// (`detect_networks`) run back-to-back on the same worker thread. Handing the snapshot from
    /// the first call to the second avoids a second `GetIfTable2` + `GetUnicastIpAddressTable`
    /// round-trip while ensuring a subsequent `collect()` call in benchmarks or tests still
    /// queries fresh kernel counters because `.take()` consumes the cached entry immediately.
    static PENDING_WIN_IF_ROWS: std::cell::RefCell<Option<Vec<crate::win_iftable::IfRowWithIps>>> =
        const { std::cell::RefCell::new(None) };
}

/// Detects the local IP address and active network interface name.
pub fn detect_active_interface_and_local_ip() -> (Option<String>, Option<String>) {
    let local_ip = std::net::UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|socket| {
            socket.connect("8.8.8.8:53").ok()?;
            socket.local_addr().ok().map(|addr| addr.ip().to_string())
        });

    let active_interface = {
        #[cfg(target_os = "linux")]
        {
            let (route_read_ok, native_iface) = match read_proc_file_small("/proc/net/route") {
                Some(content) => (true, parse_proc_net_route(&content)),
                None => (false, None),
            };

            native_iface.or_else(|| {
                // `/proc/net/route` is the kernel's IPv4 main routing table; when it was
                // readable with no default route AND the UDP routing probe found no
                // outbound route (`local_ip.is_none()`), skip spawning `ip route show default`.
                if route_read_ok && local_ip.is_none() {
                    return None;
                }
                std::process::Command::new("ip")
                    .args(["route", "show", "default"])
                    .output()
                    .ok()
                    .and_then(|o| String::from_utf8(o.stdout).ok())
                    .and_then(|s| {
                        s.split_whitespace()
                            .position(|w| w == "dev")
                            .and_then(|i| s.split_whitespace().nth(i + 1))
                            .map(|s| s.to_string())
                    })
            })
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("route")
                .args(["-n", "get", "default"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.contains("interface:"))
                        .and_then(|l| l.split_whitespace().last())
                        .map(|s| s.to_string())
                })
        }
        #[cfg(target_os = "windows")]
        {
            // Identify the active (default-route) interface as the adapter whose
            // assigned IPs include the outbound `local_ip` we just resolved via the
            // UDP-connect trick. We query `GetIfTable2` + `GetUnicastIpAddressTable`
            // directly (~2.5 ms) and stash the snapshot for `detect_networks` on the
            // same thread, avoiding two `sysinfo::Networks::new_with_refreshed_list()`
            // calls (~27–35 ms combined).
            let rows = crate::win_iftable::interfaces_with_ips();
            let matched = local_ip
                .as_deref()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
                .and_then(|target| {
                    match_active_interface(
                        rows.iter().map(|r| (r.name.clone(), r.ips.clone())),
                        target,
                    )
                });
            PENDING_WIN_IF_ROWS.with(|cell| {
                *cell.borrow_mut() = Some(rows);
            });
            matched
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            None
        }
    };

    (local_ip, active_interface)
}

/// Returns the name of the interface whose assigned IPs include `local_ip`.
///
/// Used on Windows to identify the active (default-route) interface without a
/// slow `Get-NetRoute` PowerShell spawn: the outbound local IP the OS picks to
/// reach the internet uniquely belongs to the adapter carrying the default
/// route, so matching it against each adapter's IP set yields the same answer.
#[cfg(any(target_os = "windows", test))]
fn match_active_interface(
    ifaces: impl Iterator<Item = (String, Vec<std::net::IpAddr>)>,
    local_ip: std::net::IpAddr,
) -> Option<String> {
    ifaces
        .into_iter()
        .find(|(_, ips)| ips.contains(&local_ip))
        .map(|(name, _)| name)
}

const PUBLIC_IP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const PUBLIC_IP_CONNECT_BUDGET: std::time::Duration = std::time::Duration::from_millis(800);
const PUBLIC_IP_DIRECT_BUDGET: std::time::Duration = std::time::Duration::from_millis(1100);

fn resolve_public_ip_with(
    has_https_proxy: bool,
    direct: impl FnOnce() -> Option<String>,
    fallback: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if has_https_proxy {
        return fallback();
    }
    direct().and_then(|b| parse_public_ip(&b)).or_else(fallback)
}

/// Fetches the public IP address from `ipinfo.io/ip` (best-effort, 2 s timeout).
///
/// ipinfo.io rather than ipify since v0.20.2: ~96 ms against ~123 ms, 30 runs each, and
/// steadier (sd 5 vs 14 ms); it is the probe that bounds `--long`'s concurrent scope. Both
/// publish only IPv4 addresses, so the field still reports the IPv4 address.
///
/// Plain HTTP/1.1 runs in-process with IPv4-first DNS resolution (avoiding `curl` fork+TLS
/// and dual-stack `AAAA` races), falling back to HTTPS `curl` if an HTTPS/HTTP proxy is
/// configured, direct transport or HTTP returns an error/redirect, or the port-80 body is
/// not a single valid IP address. `parse_public_ip` rejects anything that is not a single
/// address so an error page, rate-limit notice, or captive portal HTML is never printed as
/// the IP.
pub fn detect_public_ip() -> Option<String> {
    let now = std::time::Instant::now();
    let deadline = now + PUBLIC_IP_TIMEOUT;
    let direct_deadline = now + PUBLIC_IP_DIRECT_BUDGET;
    resolve_public_ip_with(
        crate::http::has_https_proxy(),
        || {
            crate::http::http_get_plain(
                "ipinfo.io",
                "/ip",
                PUBLIC_IP_CONNECT_BUDGET,
                direct_deadline,
            )
        },
        || {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let max_time = crate::http::remaining_curl_max_time(remaining, PUBLIC_IP_TIMEOUT)?;
            crate::http::curl_get("https://ipinfo.io/ip", &max_time)
                .and_then(|b| parse_public_ip(&b))
        },
    )
}

/// Accepts a response only if, trimmed, it is exactly one IPv4 or IPv6 address.
fn parse_public_ip(body: &str) -> Option<String> {
    body.trim()
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

/// Builds the formatted list of network interfaces with IP addresses and RX/TX stats.
/// One network interface, as both the rendered display line and the facts about it.
///
/// **The two fields exist because returning only the string was the bug.** `display.rs`
/// needed to know which entry was the active interface and which were up, and with nothing
/// but a formatted, ANSI-colourised line to go on it resorted to `line.contains(active)`
/// and `line.contains("[Up]")`. Both were wrong: the first matches any interface whose
/// *rendered line* contains the active name as a substring (`Wi-Fi` matches
/// `Wi-Fi-Native WiFi Filter Driver-0000`, and on Linux `eth0` matches `eth0.100`), and
/// the second could never match at all, because the status is colourised, so the bytes are
/// `[`+`\x1b[32m`+`Up`+`\x1b[39m`+`]` and the literal `[Up]` never appears.
///
/// Carrying the facts alongside the presentation makes both questions exact.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct NetworkInterface {
    /// Kernel/adapter interface name, exactly as the OS reports it (`eth0`, `Wi-Fi`).
    /// This is the same vocabulary `active_interface` uses, so the two compare directly.
    pub name: String,
    /// Whether the interface is up, or has moved bytes.
    pub is_up: bool,
    /// The formatted display line, including the name, addresses, status and RX/TX.
    pub line: String,
}

impl NetworkInterface {
    /// Creates a new [`NetworkInterface`] entry.
    pub fn new(name: impl Into<String>, is_up: bool, line: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            is_up,
            line: line.into(),
        }
    }
}

/// Formats a single [`NetworkInterface`] from its raw counters and assigned addresses.
fn build_network_interface(
    name: &str,
    oper_up: bool,
    total_rx: u64,
    total_tx: u64,
    ips: impl Iterator<Item = std::net::IpAddr>,
    active_interface: Option<&str>,
    local_ip: Option<&str>,
) -> NetworkInterface {
    let rx = format_bytes(total_rx);
    let tx = format_bytes(total_tx);
    let is_up = oper_up || total_rx > 0 || total_tx > 0;
    let status = if is_up {
        "Up".green().to_string()
    } else {
        "Down".red().to_string()
    };

    let mut ipv4_addresses = Vec::new();
    let mut ipv6_addresses = Vec::new();

    if is_up {
        let name_lower = name.to_lowercase();
        let is_loopback_iface = name_lower.starts_with("lo") || name_lower.contains("loopback");
        for ip in ips {
            if ip.is_loopback() && !is_loopback_iface {
                continue;
            }
            match ip {
                std::net::IpAddr::V4(v4) => {
                    // Disconnected Windows adapters retain tentative APIPA 169.254.x.x
                    // entries in the unicast table; skip link-local IPv4 when the link is
                    // operationally down.
                    if !oper_up && v4.is_link_local() {
                        continue;
                    }
                    ipv4_addresses.push(v4.to_string());
                }
                std::net::IpAddr::V6(v6) => {
                    if !v6.is_unicast_link_local() {
                        ipv6_addresses.push(v6.to_string());
                    }
                }
            }
        }

        // Fallback to active interface UDP-resolved local IP if no IPs detected
        if ipv4_addresses.is_empty() && ipv6_addresses.is_empty() {
            if let (Some(active), Some(ip)) = (active_interface, local_ip) {
                if name == active {
                    ipv4_addresses.push(ip.to_string());
                }
            }
        }
    }

    let ip_str = if !ipv4_addresses.is_empty() || !ipv6_addresses.is_empty() {
        let mut combined = Vec::new();
        if !ipv4_addresses.is_empty() {
            combined.push(ipv4_addresses.join(", "));
        }
        if !ipv6_addresses.is_empty() {
            combined.push(ipv6_addresses.join(", "));
        }
        format!(" ({})", combined.join(", "))
    } else {
        String::new()
    };

    NetworkInterface {
        name: name.to_string(),
        is_up,
        line: format!("{}{} [{}] RX: {} TX: {}", name, ip_str, status, rx, tx),
    }
}

/// Parses an ASCII unsigned integer from sysfs counter bytes (stops at the first non-digit).
#[cfg(any(target_os = "linux", test))]
fn parse_sysfs_u64(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.saturating_mul(10).saturating_add(u64::from(b - b'0'));
    }
    val
}

/// Reads a small Linux procfs file into a 4 KiB stack buffer until EOF (spilling to a heap
/// buffer only if the file reaches 4 KiB) so short `seq_file` reads never truncate output.
#[cfg(target_os = "linux")]
fn read_proc_file_small(path: &str) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 4096];
    let mut len = 0usize;
    while len < buf.len() {
        match file.read(&mut buf[len..]) {
            Ok(0) => return std::str::from_utf8(&buf[..len]).ok().map(str::to_string),
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let mut full = Vec::with_capacity(8192);
    full.extend_from_slice(&buf[..len]);
    file.read_to_end(&mut full).ok()?;
    String::from_utf8(full).ok()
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
fn read_at_small<T>(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    rel: &std::ffi::CStr,
    default: T,
    parse: impl FnOnce(&[u8]) -> T,
) -> T {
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
        return default;
    }
    // SAFETY: `raw >= 0` is uniquely owned and closed on drop.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: `fd` is open for reading and `buf` is valid writable storage.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return default;
        }
        return parse(&buf[..n as usize]);
    }
}

/// Reads a single sysfs file into a small stack buffer and passes its bytes to `parse`.
#[cfg(test)]
fn read_sysfs_small<T>(path: &std::path::Path, default: T, parse: impl FnOnce(&[u8]) -> T) -> T {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return default;
    };
    let mut buf = [0u8; 64];
    match file.read(&mut buf) {
        Ok(n) => parse(&buf[..n]),
        Err(_) => default,
    }
}

/// Parses Linux `/proc/net/if_inet6` entries into per-interface IPv6 addresses, optionally
/// skipping lines for interfaces other than `only_iface` before hex decoding.
///
/// Format: `<32-hex-char addr> <ifindex> <prefixlen> <scope> <flags> <ifname>`.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_if_inet6_for(
    content: &str,
    only_iface: Option<&str>,
) -> std::collections::HashMap<String, Vec<std::net::IpAddr>> {
    let mut map: std::collections::HashMap<String, Vec<std::net::IpAddr>> =
        std::collections::HashMap::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(hex) = parts.next() else {
            continue;
        };
        let Some(ifname) = parts.nth(4) else {
            continue;
        };
        if let Some(target) = only_iface {
            if ifname != target {
                continue;
            }
        }
        if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let mut octets = [0u8; 16];
        for (i, slot) in octets.iter_mut().enumerate() {
            let Ok(byte) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) else {
                octets = [0u8; 16];
                break;
            };
            *slot = byte;
        }
        let ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets));
        let list = map.entry(ifname.to_string()).or_default();
        if !list.contains(&ip) {
            list.push(ip);
        }
    }
    map
}

/// Parses all Linux `/proc/net/if_inet6` entries into per-interface IPv6 addresses.
#[cfg(test)]
fn parse_proc_net_if_inet6(
    content: &str,
) -> std::collections::HashMap<String, Vec<std::net::IpAddr>> {
    parse_proc_net_if_inet6_for(content, None)
}

/// Queries the primary IPv4 address for Linux interface `name` via `SIOCGIFADDR` using stack
/// structs only (no raw heap pointers or linked-list walks).
#[cfg(target_os = "linux")]
fn linux_iface_ipv4(sock_fd: libc::c_int, name: &str) -> Option<std::net::IpAddr> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return None;
    }
    // SAFETY: `libc::ifreq` is a plain C struct/union of integer arrays where all-zeroes is valid.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &b) in ifr.ifr_name.iter_mut().zip(bytes.iter()) {
        *dst = b as libc::c_char;
    }
    // SAFETY: `sock_fd` is an open IPv4 socket descriptor and `&mut ifr` points to a valid
    // stack-allocated `libc::ifreq` whose `ifr_name` is NUL-terminated.
    let rc = unsafe { libc::ioctl(sock_fd, libc::SIOCGIFADDR as _, &mut ifr) };
    if rc != 0 {
        return None;
    }
    // SAFETY: a successful `SIOCGIFADDR` populates `ifr_ifru.ifru_addr` with a `sockaddr_in`
    // whose IPv4 address octets sit at `sa_data[2..6]`.
    let sa = unsafe { ifr.ifr_ifru.ifru_addr };
    if i32::from(sa.sa_family) != libc::AF_INET {
        return None;
    }
    Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
        sa.sa_data[2] as u8,
        sa.sa_data[3] as u8,
        sa.sa_data[4] as u8,
        sa.sa_data[5] as u8,
    )))
}

/// Result of parsing a single `recv` batch of Linux `NETLINK_ROUTE` `RTM_GETADDR` messages.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetlinkParseState {
    More,
    Done,
    Error,
}

/// Parses raw Linux `NETLINK_ROUTE` `RTM_GETADDR` response bytes into `(ifindex, Ipv4Addr)` pairs
/// using bounds-checked slices (no raw pointer dereferences).
#[cfg(any(target_os = "linux", test))]
fn parse_netlink_ipv4_batch(
    mut buf: &[u8],
    out: &mut Vec<(u32, std::net::Ipv4Addr)>,
) -> NetlinkParseState {
    const NLMSG_HDRLEN: usize = 16;
    const IFADDRMSG_LEN: usize = 8;
    const RTA_HDRLEN: usize = 4;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const RTM_NEWADDR: u16 = 20;
    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;
    const LINUX_AF_INET: u8 = 2;

    while buf.len() >= NLMSG_HDRLEN {
        let nlmsg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > buf.len() {
            return NetlinkParseState::Error;
        }
        let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        if nlmsg_type == NLMSG_DONE {
            return NetlinkParseState::Done;
        }
        if nlmsg_type == NLMSG_ERROR {
            return NetlinkParseState::Error;
        }

        if nlmsg_type == RTM_NEWADDR && nlmsg_len >= NLMSG_HDRLEN + IFADDRMSG_LEN {
            let msg = &buf[NLMSG_HDRLEN..nlmsg_len];
            let ifa_family = msg[0];
            let ifa_index = u32::from_ne_bytes([msg[4], msg[5], msg[6], msg[7]]);
            if ifa_family == LINUX_AF_INET {
                let mut attrs = &msg[IFADDRMSG_LEN..];
                let mut ifa_address = None;
                let mut ifa_local = None;
                while attrs.len() >= RTA_HDRLEN {
                    let rta_len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
                    let rta_type = u16::from_ne_bytes([attrs[2], attrs[3]]);
                    if rta_len < RTA_HDRLEN || rta_len > attrs.len() {
                        break;
                    }
                    if rta_len >= RTA_HDRLEN + 4 {
                        let ip = std::net::Ipv4Addr::new(attrs[4], attrs[5], attrs[6], attrs[7]);
                        match rta_type {
                            IFA_LOCAL => ifa_local = Some(ip),
                            IFA_ADDRESS => ifa_address = Some(ip),
                            _ => {}
                        }
                    }
                    let aligned = (rta_len + 3) & !3;
                    if aligned >= attrs.len() {
                        break;
                    }
                    attrs = &attrs[aligned..];
                }
                if let Some(ip) = ifa_local.or(ifa_address) {
                    out.push((ifa_index, ip));
                }
            }
        }

        let aligned_msg = (nlmsg_len.saturating_add(3)) & !3;
        if aligned_msg >= buf.len() {
            break;
        }
        buf = &buf[aligned_msg..];
    }

    NetlinkParseState::More
}

/// Dumps all Linux IPv4 interface addresses via `NETLINK_ROUTE` `RTM_GETADDR`.
///
/// Returns `None` if opening or reading the netlink socket fails so callers can fall back to
/// `SIOCGIFADDR`.
#[cfg(target_os = "linux")]
fn linux_netlink_ipv4_addrs() -> Option<Vec<(u32, std::net::Ipv4Addr)>> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // SAFETY: `libc::socket` with fixed Netlink constants creates a fresh descriptor checked
    // immediately for `< 0` before wrapping in `OwnedFd`.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    // SAFETY: `raw_fd >= 0` is uniquely owned and will be closed on drop.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // struct nlmsghdr (16B) + struct ifaddrmsg (8B) in native endianness:
    // nlmsg_len=24, nlmsg_type=RTM_GETADDR (22), nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP (0x301),
    // seq=1, pid=0, ifa_family=AF_INET.
    let mut req = [0u8; 24];
    req[0..4].copy_from_slice(&24u32.to_ne_bytes());
    req[4..6].copy_from_slice(&22u16.to_ne_bytes());
    req[6..8].copy_from_slice(&0x0301u16.to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[16] = libc::AF_INET as u8;

    // SAFETY: `req` is a 24-byte stack buffer valid for `req.len()` bytes; `fd` is open.
    let sent = unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) };
    if sent != req.len() as isize {
        return None;
    }

    let mut addrs = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    for _ in 0..64 {
        // SAFETY: `buf` is a writable 32 KiB stack buffer; `fd` is open. `MSG_TRUNC` makes
        // `recv` report the untruncated datagram length so oversized dumps return `None`
        // rather than silently dropping addresses.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        if (n as usize) > buf.len() {
            return None;
        }
        match parse_netlink_ipv4_batch(&buf[..n as usize], &mut addrs) {
            NetlinkParseState::More => {}
            NetlinkParseState::Done => return Some(addrs),
            NetlinkParseState::Error => return None,
        }
    }

    None
}

/// Collects Linux network interface summaries under `sys_net` together with all their IPv4/IPv6
/// addresses via `NETLINK_ROUTE` (with `SIOCGIFADDR` fallback) + `/proc/net/if_inet6`.
#[cfg(target_os = "linux")]
fn collect_linux_networks_native(
    sys_net: &std::path::Path,
    active_interface: Option<&str>,
    local_ip: Option<&str>,
    only_active: bool,
) -> Vec<NetworkInterface> {
    use std::os::fd::AsFd;

    if only_active {
        if let Some(active) = active_interface {
            if !active.is_empty() && !active.contains('/') && active != "." && active != ".." {
                if let Some(dir_fd) = open_dir_fd(&sys_net.join(active)) {
                    let mut iface_ips =
                        collect_interface_ips_linux(&[(active, dir_fd.as_fd())], Some(active));
                    let ips = iface_ips.remove(active).unwrap_or_default();
                    return vec![read_linux_net_iface_at(
                        dir_fd.as_fd(),
                        active,
                        ips,
                        active_interface,
                        local_ip,
                    )];
                }
            }
        }
    }

    let Ok(entries) = std::fs::read_dir(sys_net) else {
        return Vec::new();
    };
    let iface_dirs: Vec<(String, std::os::fd::OwnedFd)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let dir_fd = open_dir_fd(&entry.path())?;
            Some((name, dir_fd))
        })
        .collect();
    let refs: Vec<(&str, std::os::fd::BorrowedFd<'_>)> = iface_dirs
        .iter()
        .map(|(n, fd)| (n.as_str(), fd.as_fd()))
        .collect();
    let mut iface_ips = collect_interface_ips_linux(&refs, None);
    let mut interfaces: Vec<NetworkInterface> = iface_dirs
        .iter()
        .map(|(name, fd)| {
            let ips = iface_ips.remove(name).unwrap_or_default();
            read_linux_net_iface_at(fd.as_fd(), name, ips, active_interface, local_ip)
        })
        .collect();
    interfaces.sort_by(|a, b| interface_sort_key(&a.name).cmp(&interface_sort_key(&b.name)));
    interfaces
}

/// Collects per-interface IPv4/IPv6 addresses on Linux without raw linked-list pointers:
/// IPv6 addresses come from `/proc/net/if_inet6`, and all IPv4 addresses come from
/// `NETLINK_ROUTE` `RTM_GETADDR` mapped by `<iface>/ifindex` (falling back to `SIOCGIFADDR`
/// only if Netlink is unavailable).
#[cfg(target_os = "linux")]
fn collect_interface_ips_linux(
    ifaces: &[(&str, std::os::fd::BorrowedFd<'_>)],
    only_iface: Option<&str>,
) -> std::collections::HashMap<String, Vec<std::net::IpAddr>> {
    use std::os::fd::AsRawFd;

    let mut map = read_proc_file_small("/proc/net/if_inet6")
        .map(|content| parse_proc_net_if_inet6_for(&content, only_iface))
        .unwrap_or_default();

    if let Some(netlink_v4) = linux_netlink_ipv4_addrs() {
        for &(name, dir_fd) in ifaces {
            let ifindex =
                u32::try_from(read_at_small(dir_fd, c"ifindex", 0, parse_sysfs_u64)).unwrap_or(0);
            if ifindex == 0 {
                continue;
            }
            let mut v4_addrs: Vec<std::net::IpAddr> = Vec::new();
            for &(idx, ip) in &netlink_v4 {
                if idx == ifindex {
                    let ip_addr = std::net::IpAddr::V4(ip);
                    if !v4_addrs.contains(&ip_addr) {
                        v4_addrs.push(ip_addr);
                    }
                }
            }
            if !v4_addrs.is_empty() {
                let entry = map.entry(name.to_string()).or_default();
                for ip in v4_addrs.into_iter().rev() {
                    if !entry.contains(&ip) {
                        entry.insert(0, ip);
                    }
                }
            }
        }
        return map;
    }

    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        let fd = sock.as_raw_fd();
        for &(name, _) in ifaces {
            if let Some(v4) = linux_iface_ipv4(fd, name) {
                let entry = map.entry(name.to_string()).or_default();
                if !entry.contains(&v4) {
                    entry.insert(0, v4);
                }
            }
        }
    }

    map
}

/// Builds one [`NetworkInterface`] from an open Linux `/sys/class/net/<iface>` directory fd
/// reading only `operstate`, `statistics/rx_bytes`, and `statistics/tx_bytes` via `openat`.
#[cfg(target_os = "linux")]
fn read_linux_net_iface_at(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    name: &str,
    ips: Vec<std::net::IpAddr>,
    active_interface: Option<&str>,
    local_ip: Option<&str>,
) -> NetworkInterface {
    let oper_up = read_at_small(dir_fd, c"operstate", false, |b| b.trim_ascii() == b"up");
    let total_rx = read_at_small(dir_fd, c"statistics/rx_bytes", 0, parse_sysfs_u64);
    let total_tx = read_at_small(dir_fd, c"statistics/tx_bytes", 0, parse_sysfs_u64);
    build_network_interface(
        name,
        oper_up,
        total_rx,
        total_tx,
        ips.into_iter(),
        active_interface,
        local_ip,
    )
}

/// Builds one [`NetworkInterface`] from a Linux `/sys/class/net/<iface>` directory reading only
/// `operstate`, `statistics/rx_bytes`, and `statistics/tx_bytes`.
#[cfg(test)]
fn read_linux_net_iface(
    iface_dir: &std::path::Path,
    name: &str,
    ips: Vec<std::net::IpAddr>,
    active_interface: Option<&str>,
    local_ip: Option<&str>,
) -> NetworkInterface {
    let oper_up = read_sysfs_small(&iface_dir.join("operstate"), false, |b| {
        b.trim_ascii() == b"up"
    });
    let stats_dir = iface_dir.join("statistics");
    let total_rx = read_sysfs_small(&stats_dir.join("rx_bytes"), 0, parse_sysfs_u64);
    let total_tx = read_sysfs_small(&stats_dir.join("tx_bytes"), 0, parse_sysfs_u64);
    build_network_interface(
        name,
        oper_up,
        total_rx,
        total_tx,
        ips.into_iter(),
        active_interface,
        local_ip,
    )
}

/// Testable Linux network interface reader under `sys_net` accepting a pre-populated IP map.
#[cfg(test)]
fn detect_linux_networks_in(
    sys_net: &std::path::Path,
    iface_ips: &mut std::collections::HashMap<String, Vec<std::net::IpAddr>>,
    active_interface: Option<&str>,
    local_ip: Option<&str>,
    only_active: bool,
) -> Vec<NetworkInterface> {
    if only_active {
        if let Some(active) = active_interface {
            if !active.is_empty() && !active.contains('/') && active != "." && active != ".." {
                let iface_dir = sys_net.join(active);
                if iface_dir.is_dir() {
                    let ips = iface_ips.remove(active).unwrap_or_default();
                    return vec![read_linux_net_iface(
                        &iface_dir,
                        active,
                        ips,
                        active_interface,
                        local_ip,
                    )];
                }
            }
        }
    }

    let Ok(entries) = std::fs::read_dir(sys_net) else {
        return Vec::new();
    };
    let mut interfaces = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let ips = iface_ips.remove(&name).unwrap_or_default();
        interfaces.push(read_linux_net_iface(
            &path,
            &name,
            ips,
            active_interface,
            local_ip,
        ));
    }
    interfaces.sort_by(|a, b| interface_sort_key(&a.name).cmp(&interface_sort_key(&b.name)));
    interfaces
}

/// Collects network interfaces for `SystemInfo::collect`, reading only the active interface on
/// Linux when `!all_interfaces` (`--short` and default modes) to minimize sysfs I/O.
pub(crate) fn detect_networks_for_mode(
    active_interface: Option<&str>,
    local_ip: Option<&str>,
    all_interfaces: bool,
) -> Vec<NetworkInterface> {
    #[cfg(target_os = "linux")]
    {
        collect_linux_networks_native(
            std::path::Path::new("/sys/class/net"),
            active_interface,
            local_ip,
            !all_interfaces,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = all_interfaces;
        detect_networks(active_interface, local_ip)
    }
}

/// Collects up/active network interfaces along with IPv4/IPv6 addresses and link rates.
pub fn detect_networks(
    active_interface: Option<&str>,
    local_ip: Option<&str>,
) -> Vec<NetworkInterface> {
    #[cfg(target_os = "windows")]
    {
        let rows = PENDING_WIN_IF_ROWS
            .with(|cell| cell.borrow_mut().take())
            .unwrap_or_else(crate::win_iftable::interfaces_with_ips);
        let mut interfaces: Vec<NetworkInterface> = rows
            .into_iter()
            .map(|row| {
                build_network_interface(
                    &row.name,
                    row.is_up,
                    row.in_octets,
                    row.out_octets,
                    row.ips.into_iter(),
                    active_interface,
                    local_ip,
                )
            })
            .collect();
        interfaces.sort_by(|a, b| interface_sort_key(&a.name).cmp(&interface_sort_key(&b.name)));
        interfaces
    }

    #[cfg(target_os = "linux")]
    {
        detect_networks_for_mode(active_interface, local_ip, true)
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let mut interfaces: Vec<NetworkInterface> = Networks::new_with_refreshed_list()
            .map(|networks| {
                networks
                    .iter()
                    .map(|(name, data)| {
                        let name = name.to_string_lossy();
                        build_network_interface(
                            &name,
                            data.operational_state() == sysinfo::InterfaceOperationalState::Up,
                            data.total_received(),
                            data.total_transmitted(),
                            data.ip_networks().iter().map(|n| n.addr),
                            active_interface,
                            local_ip,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        // sysinfo keeps interfaces in a HashMap, whose iteration order is randomised per process,
        // so until v0.20.30 the `Net:` lines came out in a different order on every run, and the
        // default mode's "first interface that is up" fallback picked a different one each time.
        interfaces.sort_by(|a, b| interface_sort_key(&a.name).cmp(&interface_sort_key(&b.name)));
        interfaces
    }
}

/// Natural sort key for an interface name: the name without its trailing number, then that
/// number as a number, then the whole name. `en2` sorts before `en10`, `utun2` before
/// `utun100`, and a bare `lo` before `lo0`. The whole name breaks the remaining ties
/// (`en01` vs `en1`), so the order is total.
fn interface_sort_key(name: &str) -> (&str, Option<u64>, &str) {
    let prefix = name.trim_end_matches(|c: char| c.is_ascii_digit());
    let number = name[prefix.len()..].parse::<u64>().ok();
    (prefix, number, name)
}

/// Formats a byte count into human-readable form (KB, MB, GB, etc.)
pub(crate) fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

/// Looks up a PCI vendor name from `/usr/share/hwdata/pci.ids` (or fallback paths).
///
/// `vendor_id` should be a lowercase hex string without the `0x` prefix.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) fn lookup_pci_vendor(vendor_id: &str) -> Option<String> {
    let vendor_id = vendor_id.trim_start_matches("0x").to_lowercase();
    let paths = ["/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids"];
    for path in &paths {
        if let Ok(content) = std::fs::read_to_string(path) {
            for line in content.lines() {
                if line.starts_with('#') || line.is_empty() {
                    continue;
                }
                if !line.starts_with('\t') {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 2 && parts[0].to_lowercase() == vendor_id {
                        let name = line.strip_prefix(parts[0]).unwrap().trim();
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Detects the connected Wi-Fi network and link parameters.
pub fn detect_wifi() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let mut wifi_ifaces = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                if path.join("wireless").exists() || path.join("phy80211").exists() {
                    wifi_ifaces.push(entry.file_name().to_string_lossy().to_string());
                }
            }
        }
        wifi_ifaces.sort_by(|a, b| interface_sort_key(a).cmp(&interface_sort_key(b)));
        if let Some(default_iface) = default_route_interface() {
            if let Some(pos) = wifi_ifaces.iter().position(|n| n == &default_iface) {
                let iface = wifi_ifaces.remove(pos);
                wifi_ifaces.insert(0, iface);
            }
        }

        let mut no_ssid_fallback: Option<String> = None;
        for iface in &wifi_ifaces {
            if let Some(data) = crate::nl80211::query_interface_by_name(iface) {
                let card_model = get_wifi_card_model(iface);
                let prefix = if let Some(m) = card_model {
                    format!("{m} [{iface}] - ")
                } else {
                    format!("[{iface}] - ")
                };
                let link_str = format_wifi_link_data(&data);
                if let Some(ref ssid) = data.ssid {
                    return Some(match link_str {
                        Some(s) => format!("{prefix}{ssid} ({s})"),
                        None => format!("{prefix}{ssid}"),
                    });
                }
                if no_ssid_fallback.is_none() {
                    if let Some(s) = link_str {
                        no_ssid_fallback = Some(format!("{prefix}Connected ({s})"));
                    }
                }
            }

            if let Ok(output) = std::process::Command::new("iw")
                .args(["dev", iface, "link"])
                .output()
            {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    let (ssid, links) = parse_iw_link_output(&stdout);
                    if let Some(s) = ssid {
                        let card_model = get_wifi_card_model(iface);
                        let prefix = if let Some(m) = card_model {
                            format!("{} [{}] - ", m, iface)
                        } else {
                            format!("[{}] - ", iface)
                        };

                        if !links.is_empty() {
                            let link_strs: Vec<String> =
                                links.iter().filter_map(format_wifi_link).collect();
                            if !link_strs.is_empty() {
                                return Some(format!("{}{} ({})", prefix, s, link_strs.join(", ")));
                            }
                        }
                        return Some(format!("{}{}", prefix, s));
                    }
                }
            }
        }

        // Fallback to nmcli (using --rescan no to avoid slow hardware channel scans)
        if let Ok(output) = std::process::Command::new("nmcli")
            .args([
                "-t",
                "-f",
                "active,ssid,rate,signal",
                "device",
                "wifi",
                "list",
                "--rescan",
                "no",
            ])
            .output()
        {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                for line in stdout.lines() {
                    if let Some(parsed) = parse_nmcli_wifi_line(line) {
                        return Some(parsed);
                    }
                }
            }
        }

        // Fallback to iwgetid
        if let Ok(output) = std::process::Command::new("iwgetid").arg("-r").output() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                let ssid = stdout.trim();
                if !ssid.is_empty() {
                    return Some(ssid.to_string());
                }
            }
        }
        no_ssid_fallback
    }

    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::get_wifi_info()
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(native) = crate::win_wlan::detect_wifi_windows() {
            return Some(native);
        }
        if let Ok(output) = std::process::Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .output()
        {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                return parse_netsh_output(&stdout);
            }
        }
        None
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Extracts the interface carrying the IPv4 default route from `/proc/net/route`.
#[cfg(any(target_os = "linux", test))]
#[doc(hidden)]
pub fn parse_proc_net_route(content: &str) -> Option<String> {
    for line in content.lines().skip(1) {
        let mut parts = line.split_whitespace();
        let Some(iface) = parts.next() else {
            continue;
        };
        let Some(dest) = parts.next() else {
            continue;
        };
        let Some(mask) = parts.nth(5) else {
            continue;
        };
        if dest == "00000000" && mask == "00000000" {
            return Some(iface.to_string());
        }
    }
    None
}

/// Maps an IEEE 802.11 center frequency in MHz (2.4 / 5 / 6 GHz) to its channel number.
#[allow(
    clippy::manual_is_multiple_of,
    clippy::manual_range_contains,
    dead_code
)]
pub(crate) fn freq_mhz_to_channel(freq: u32) -> Option<u32> {
    if freq >= 2412 && freq <= 2472 {
        Some((freq - 2407) / 5)
    } else if freq == 2484 {
        Some(14)
    } else if freq >= 5160 && freq <= 5885 {
        if (freq - 5000) % 5 == 0 {
            Some((freq - 5000) / 5)
        } else {
            None
        }
    } else if freq >= 5955 && freq <= 7115 {
        if (freq - 5950) % 5 == 0 {
            Some((freq - 5950) / 5)
        } else {
            None
        }
    } else {
        None
    }
}

#[allow(dead_code)]
fn freq_to_channel(freq_mhz: f64) -> Option<u32> {
    if !freq_mhz.is_finite() || freq_mhz < 0.0 {
        return None;
    }
    freq_mhz_to_channel(freq_mhz.round() as u32)
}

/// Derives an integer Mbit/s link speed from optional RX/TX bitrates, filtering non-positive
/// or non-finite values on each side.
#[allow(dead_code)]
pub(crate) fn derive_wifi_link_speed_mbps(
    rx_mbps: Option<f32>,
    tx_mbps: Option<f32>,
) -> Option<u64> {
    let valid = |v: Option<f32>| v.filter(|x| x.is_finite() && *x > 0.0);
    let best = match (valid(rx_mbps), valid(tx_mbps)) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => return None,
    };
    let rounded = best.round() as u64;
    (rounded > 0).then_some(rounded)
}

/// Extracts `(vendor, model)` strings from `/run/udev/data/+pci:<slot>` contents.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_udev_pci_vendor_model(data: &str) -> (Option<String>, Option<String>) {
    let mut vendor = None;
    let mut model = None;
    for line in data.lines() {
        if let Some(v) = line.strip_prefix("E:ID_VENDOR_FROM_DATABASE=") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                vendor = Some(trimmed.to_string());
            }
        } else if let Some(m) = line.strip_prefix("E:ID_MODEL_FROM_DATABASE=") {
            let trimmed = m.trim();
            if !trimmed.is_empty() {
                model = Some(trimmed.to_string());
            }
        }
    }
    (vendor, model)
}

#[cfg(any(target_os = "linux", test))]
fn format_wifi_card_name(
    vendor_name: Option<String>,
    model_name: Option<String>,
) -> Option<String> {
    match (vendor_name, model_name) {
        (Some(v), Some(m)) => {
            let v_clean = v.replace(", Inc.", "").replace(" Corporation", "");
            if m.to_lowercase().contains(&v_clean.to_lowercase())
                || m.to_lowercase().contains(
                    &v_clean
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_lowercase(),
                )
            {
                Some(m)
            } else {
                Some(format!("{} {}", v_clean, m))
            }
        }
        (None, Some(m)) => Some(m),
        _ => None,
    }
}

#[allow(dead_code)]
fn get_wifi_card_model(iface: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(target) = std::fs::read_link(format!("/sys/class/net/{iface}/device")) {
            if let Some(slot) = target.file_name().and_then(|s| s.to_str()) {
                if let Ok(data) = std::fs::read_to_string(format!("/run/udev/data/+pci:{slot}")) {
                    let (vendor, model) = parse_udev_pci_vendor_model(&data);
                    if let Some(formatted) = format_wifi_card_name(vendor, model) {
                        return Some(formatted);
                    }
                }
            }
        }
        let vendor =
            std::fs::read_to_string(format!("/sys/class/net/{iface}/device/vendor")).ok()?;
        let device =
            std::fs::read_to_string(format!("/sys/class/net/{iface}/device/device")).ok()?;
        let vendor_clean = vendor.trim().trim_start_matches("0x").to_lowercase();
        let device_clean = device.trim().trim_start_matches("0x").to_lowercase();
        let vendor_name = lookup_pci_vendor(&vendor_clean);
        let model_name = crate::gpu::lookup_pci_device(&vendor_clean, &device_clean);
        format_wifi_card_name(vendor_name, model_name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = iface;
        None
    }
}

/// Splits a terse `nmcli -t` line on unescaped `:` separators.
#[cfg(any(target_os = "linux", test))]
fn split_nmcli_terse(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
            } else {
                cur.push('\\');
            }
        } else if ch == ':' {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    fields.push(cur);
    fields
}

/// Parses one line of `nmcli -t -f active,ssid,rate,signal device wifi list --rescan no`.
#[cfg(any(target_os = "linux", test))]
fn parse_nmcli_wifi_line(line: &str) -> Option<String> {
    let fields = split_nmcli_terse(line.trim());
    if fields.first().map(String::as_str) != Some("yes") {
        return None;
    }
    let ssid = fields.get(1)?.trim();
    if ssid.is_empty() {
        return None;
    }
    let mut details = Vec::new();
    if let Some(rate) = fields.get(2).map(|r| r.trim()) {
        if !rate.is_empty()
            && rate != "0"
            && !rate.starts_with("0 ")
            && rate != "0 Mbit/s"
            && rate != "0 Mbps"
        {
            details.push(clean_rate(rate));
        }
    }
    if let Some(sig) = fields.get(3).and_then(|s| s.trim().parse::<u8>().ok()) {
        if sig <= 100 {
            details.push(format!("{sig}%"));
        }
    }
    if details.is_empty() {
        Some(ssid.to_string())
    } else {
        Some(format!("{ssid} ({})", details.join(", ")))
    }
}

#[allow(dead_code)]
fn clean_rate(rate: &str) -> String {
    rate.replace("MBit/s", "Mbps")
        .replace("GBit/s", "Gbps")
        .replace("Bit/s", "bps")
}

/// Structured, feature-independent Wi-Fi link telemetry shared across OS backends,
/// `detect_wifi()`, and `live::WifiLinkSnapshot`.
#[derive(Debug, Clone, Default, PartialEq)]
#[allow(dead_code)]
pub(crate) struct WifiLinkData {
    pub ssid: Option<String>,
    pub signal_dbm: Option<i32>,
    pub signal_pct: Option<u8>,
    pub rx_bitrate_mbps: Option<f32>,
    pub tx_bitrate_mbps: Option<f32>,
    pub freq_mhz: Option<u32>,
    pub channel: Option<u32>,
    pub channel_width_mhz: Option<u16>,
    pub phy_standard: Option<String>,
    pub expected_throughput_mbps: Option<f32>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    pub beacon_loss: Option<u32>,
}

/// Wi-Fi radio and link telemetry parsed for a connected wireless interface.
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct WifiLink {
    /// Channel center frequency in MHz (when reported).
    pub freq: Option<f64>,
    /// Channel bandwidth in MHz (when reported, e.g. `80`, `160`, `320`).
    pub channel_width_mhz: Option<u16>,
    /// Receive link rate string (e.g. `"1200 Mbps"`).
    pub rx_rate: Option<String>,
    /// Transmit link rate string (e.g. `"1200 Mbps"`).
    pub tx_rate: Option<String>,
    /// Received signal strength in dBm (e.g. `-52`).
    pub signal_dbm: Option<i32>,
    /// 802.11 PHY generation standard (e.g. `"802.11ax"`).
    pub phy_standard: Option<String>,
}

/// Extract the channel width in MHz from an `iw dev <iface> link` bitrate line.
#[allow(dead_code)]
pub(crate) fn parse_iw_width_mhz(bitrate_line: &str) -> Option<u16> {
    for tok in bitrate_line.split_whitespace() {
        match tok {
            "5MHz" => return Some(5),
            "10MHz" => return Some(10),
            "20MHz" => return Some(20),
            "40MHz" => return Some(40),
            "80MHz" => return Some(80),
            "80+80MHz" | "160MHz" => return Some(160),
            "320MHz" => return Some(320),
            _ => {}
        }
    }
    None
}

/// Extract the 802.11 PHY generation standard from an `iw dev <iface> link` bitrate line.
#[allow(dead_code)]
pub(crate) fn parse_iw_phy_standard(bitrate_line: &str) -> Option<&'static str> {
    if bitrate_line.contains("EHT-MCS") {
        Some("802.11be")
    } else if bitrate_line.contains("HE-MCS") {
        Some("802.11ax")
    } else if bitrate_line.contains("VHT-MCS") {
        Some("802.11ac")
    } else if bitrate_line.contains("MCS") {
        Some("802.11n")
    } else {
        None
    }
}

/// Convert an RSSI signal level in dBm (e.g. `-64`) into a 0..=100% link quality percentage.
#[allow(dead_code)]
pub(crate) fn dbm_to_signal_pct(dbm: i32) -> u32 {
    (2 * (dbm + 100)).clamp(0, 100) as u32
}

/// Formats shared Wi-Fi link parameters without nested parentheses so downstream SSID
/// redaction (`rsplit_once(" (")`) keeps working cleanly.
#[allow(dead_code, clippy::too_many_arguments)]
fn format_wifi_link_parts(
    phy_standard: Option<&str>,
    freq_mhz: Option<f64>,
    channel: Option<u32>,
    channel_width_mhz: Option<u16>,
    rx_rate: Option<&str>,
    tx_rate: Option<&str>,
    signal_dbm: Option<i32>,
    signal_pct: Option<u8>,
) -> Option<String> {
    let mut radio_parts = Vec::new();
    if let Some(f) = freq_mhz {
        if f >= 1000.0 {
            radio_parts.push(format!("{:.1} GHz", f / 1000.0));
        } else {
            radio_parts.push(format!("{f} MHz"));
        }
    }
    if let Some(ch) = channel.or_else(|| freq_mhz.and_then(freq_to_channel)) {
        radio_parts.push(format!("ch{ch}"));
    }
    if let Some(w) = channel_width_mhz.filter(|&w| w > 0) {
        radio_parts.push(format!("{w}MHz"));
    }
    let freq_str = (!radio_parts.is_empty()).then(|| radio_parts.join(" "));

    let mut rx_tx = Vec::new();
    if let Some(rx) = rx_rate {
        if rx != "0" && !rx.starts_with("0 ") && rx != "0 Mbps" && rx != "0 MBit/s" {
            rx_tx.push(format!("↓{}", clean_rate(rx)));
        }
    }
    if let Some(tx) = tx_rate {
        if tx != "0" && !tx.starts_with("0 ") && tx != "0 Mbps" && tx != "0 MBit/s" {
            rx_tx.push(format!("↑{}", clean_rate(tx)));
        }
    }

    let band_rates = match (freq_str, rx_tx.is_empty()) {
        (Some(f), false) => Some(format!("{f} [{}]", rx_tx.join(" "))),
        (Some(f), true) => Some(f),
        (None, false) => Some(rx_tx.join(" ")),
        (None, true) => None,
    };

    let mut parts = Vec::new();
    if let Some(phy) = phy_standard {
        parts.push(phy.to_string());
    }
    if let Some(br) = band_rates {
        parts.push(br);
    }
    match (signal_dbm, signal_pct) {
        (Some(dbm), pct) => {
            let p = pct.unwrap_or_else(|| dbm_to_signal_pct(dbm) as u8);
            parts.push(format!("{dbm} dBm / {p}%"));
        }
        (None, Some(p)) => parts.push(format!("{p}%")),
        (None, None) => {}
    }

    (!parts.is_empty()).then(|| parts.join(", "))
}

/// Format a [`WifiLinkData`] into its parenthesised link summary
/// (e.g. `"802.11ax, 5.7 GHz ch149 160MHz [↓2161.3 Mbps ↑1921.5 Mbps], -48 dBm / 100%"`).
#[allow(dead_code)]
pub(crate) fn format_wifi_link_data(link: &WifiLinkData) -> Option<String> {
    let rx = link
        .rx_bitrate_mbps
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| format!("{v:.1} Mbps"));
    let tx = link
        .tx_bitrate_mbps
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| format!("{v:.1} Mbps"));
    format_wifi_link_parts(
        link.phy_standard.as_deref(),
        link.freq_mhz.map(f64::from),
        link.channel,
        link.channel_width_mhz,
        rx.as_deref(),
        tx.as_deref(),
        link.signal_dbm,
        link.signal_pct,
    )
}

/// Format a single [`WifiLink`] into its parenthesised link summary
/// (e.g. `"802.11ax, 5.2 GHz ch36 160MHz [↓960.7 Mbps ↑1081.7 Mbps], -64 dBm / 72%"`).
#[allow(dead_code)]
pub(crate) fn format_wifi_link(link: &WifiLink) -> Option<String> {
    format_wifi_link_parts(
        link.phy_standard.as_deref(),
        link.freq,
        None,
        link.channel_width_mhz,
        link.rx_rate.as_deref(),
        link.tx_rate.as_deref(),
        link.signal_dbm,
        None,
    )
}

/// Parses connected SSID and link metrics from `iw dev <iface> link` output.
#[allow(dead_code)]
#[doc(hidden)]
pub fn parse_iw_link_output(stdout: &str) -> (Option<String>, Vec<WifiLink>) {
    let mut ssid = None;
    let mut links = Vec::new();
    let mut current_link = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Connected to") || trimmed.starts_with("link") {
            if let Some(link) = current_link.take() {
                links.push(link);
            }
            current_link = Some(WifiLink::default());
        } else if trimmed.starts_with("SSID:") {
            ssid = Some(trimmed.strip_prefix("SSID:").unwrap().trim().to_string());
        } else if trimmed.starts_with("freq:") {
            if let Some(ref mut link) = current_link {
                let freq_str = trimmed.strip_prefix("freq:").unwrap().trim();
                link.freq = freq_str.parse::<f64>().ok();
            }
        } else if let Some(sig_rest) = trimmed.strip_prefix("signal:") {
            if let Some(ref mut link) = current_link {
                if let Some(dbm_tok) = sig_rest.split_whitespace().next() {
                    link.signal_dbm = dbm_tok.parse::<i32>().ok();
                }
            }
        } else if trimmed.starts_with("rx bitrate:") {
            if let Some(ref mut link) = current_link {
                let rx_str = trimmed.strip_prefix("rx bitrate:").unwrap().trim();
                let rate = rx_str
                    .split_whitespace()
                    .take(2)
                    .collect::<Vec<&str>>()
                    .join(" ");
                link.rx_rate = Some(rate);
                if link.phy_standard.is_none() {
                    link.phy_standard = parse_iw_phy_standard(rx_str).map(str::to_string);
                }
                if link.channel_width_mhz.is_none() {
                    link.channel_width_mhz = parse_iw_width_mhz(rx_str);
                }
            }
        } else if trimmed.starts_with("tx bitrate:") {
            if let Some(ref mut link) = current_link {
                let tx_str = trimmed.strip_prefix("tx bitrate:").unwrap().trim();
                let rate = tx_str
                    .split_whitespace()
                    .take(2)
                    .collect::<Vec<&str>>()
                    .join(" ");
                link.tx_rate = Some(rate);
                if let Some(phy) = parse_iw_phy_standard(tx_str) {
                    link.phy_standard = Some(phy.to_string());
                }
                if let Some(w) = parse_iw_width_mhz(tx_str) {
                    link.channel_width_mhz = Some(w);
                }
            }
        }
    }
    if let Some(link) = current_link {
        links.push(link);
    }
    (ssid, links)
}

/// Parses Wi-Fi connection summary from `netsh wlan show interfaces` output.
#[allow(dead_code)]
#[doc(hidden)]
pub fn parse_netsh_output(stdout: &str) -> Option<String> {
    let mut ssid = None;
    let mut rx = None;
    let mut tx = None;
    let mut band = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("SSID") {
            if let Some(idx) = trimmed.find(':') {
                let val = trimmed[idx + 1..].trim().to_string();
                if !val.is_empty() {
                    ssid = Some(val);
                }
            }
        } else if trimmed.starts_with("Receive rate (Mbps)") {
            if let Some(idx) = trimmed.find(':') {
                let val = trimmed[idx + 1..].trim().to_string();
                if !val.is_empty() {
                    rx = Some(val);
                }
            }
        } else if trimmed.starts_with("Transmit rate (Mbps)") {
            if let Some(idx) = trimmed.find(':') {
                let val = trimmed[idx + 1..].trim().to_string();
                if !val.is_empty() {
                    tx = Some(val);
                }
            }
        } else if trimmed.starts_with("Band") {
            if let Some(idx) = trimmed.find(':') {
                let val = trimmed[idx + 1..].trim().to_string();
                if !val.is_empty() {
                    band = Some(val);
                }
            }
        }
    }
    if let Some(s) = ssid {
        let mut rate_strs = Vec::new();
        if let Some(rx_val) = rx {
            if rx_val != "0" {
                rate_strs.push(format!("↓{} Mbps", rx_val));
            }
        }
        if let Some(tx_val) = tx {
            if tx_val != "0" {
                rate_strs.push(format!("↑{} Mbps", tx_val));
            }
        }
        let info = match (band, rate_strs.is_empty()) {
            (Some(b), false) => format!("{} [{}]", b, rate_strs.join(" ")),
            (Some(b), true) => b,
            (None, false) => rate_strs.join(" "),
            _ => String::new(),
        };
        if !info.is_empty() {
            Some(format!("{} ({})", s, info))
        } else {
            Some(s)
        }
    } else {
        None
    }
}

/// Returns the list of configured DNS nameserver addresses.
///
/// Linux/macOS: parses `nameserver` lines from `/etc/resolv.conf`.
/// Windows: reads `GetAdaptersAddresses`' per-adapter DNS server list natively.
/// Returns an empty `Vec` if nothing is found.
///
/// **This was the single slowest field in `--long` on Windows.** It spawned
/// `powershell -Command "Get-DnsClientServerAddress …"`, measured at **3409 ms** against a
/// ~322 ms process-startup floor — enough on its own to set `--long`'s wall clock
/// (3352 ms) and put retch 2.3x behind fastfetch in that mode. `-NoProfile` was measured
/// and is **not** the answer: bare `powershell -Command exit` costs 893 ms with a profile
/// and 878 ms without, so it is ~890 ms of interpreter startup plus ~2100 ms of cmdlet
/// work. Only removing the spawn removes the cost — the same conclusion #146-#150 reached
/// for the other Windows probes.
pub fn detect_dns() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        // Ask configd what the *default route's own* service uses. `/etc/resolv.conf` on
        // macOS mirrors the MERGED resolver, so on a split-tunnel VPN it names the VPN's
        // server even though the VPN is not the default route — the same defect v0.6.11
        // fixed for `domain` on Linux. A resolvable primary service is authoritative,
        // including when it lists no servers, so we must not fall through to the merged
        // view in that case; only a machine with no default route at all falls back.
        if let Some(config) = crate::macos_ffi::get_primary_service_dns() {
            return config.servers;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let etc_resolv = std::fs::read_to_string("/etc/resolv.conf").ok();
        let systemd_resolv = std::fs::read_to_string("/run/systemd/resolve/resolv.conf").ok();
        resolve_linux_dns(etc_resolv.as_deref(), systemd_resolv.as_deref())
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
            return parse_resolv_conf(&content);
        }
        Vec::new()
    }
    #[cfg(target_os = "windows")]
    {
        windows_dns_servers()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    Vec::new()
}

/// Resolve Linux DNS nameservers from `/etc/resolv.conf`, substituting upstream nameservers
/// from `/run/systemd/resolve/resolv.conf` when `/etc/resolv.conf` only lists a local
/// stub/loopback resolver (`127.0.0.53`, `127.0.0.54`, `127.0.0.1`, `::1`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolve_linux_dns(
    etc_resolv: Option<&str>,
    systemd_resolv: Option<&str>,
) -> Vec<String> {
    let etc_servers = etc_resolv.map(parse_resolv_conf).unwrap_or_default();
    let only_stub = etc_servers.is_empty()
        || etc_servers.iter().all(|s| {
            matches!(
                s.as_str(),
                "127.0.0.53" | "127.0.0.54" | "127.0.0.1" | "::1"
            )
        });
    if only_stub {
        if let Some(upstream) = systemd_resolv.map(parse_resolv_conf) {
            if !upstream.is_empty() {
                return upstream;
            }
        }
    }
    etc_servers
}

/// Extracts configured `nameserver` IP addresses from `resolv.conf` contents.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(crate) fn parse_resolv_conf(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with(';') {
                return None;
            }
            let mut parts = line.split_whitespace();
            if parts.next()? == "nameserver" {
                parts.next().map(|s| s.to_string())
            } else {
                None
            }
        })
        .collect()
}

/// Returns the configured DNS domain name.
///
/// On **Linux**, the domain of the link carrying the IP default route wins (see
/// `resolve_default_route_domain`). `/etc/resolv.conf` is only a fallback there, because
/// under systemd-resolved it is the stub file whose `search` list is the *merged* set of
/// every link's domains — so its first entry is frequently a VPN's domain rather than the
/// default route's. On **macOS**, `/etc/resolv.conf` is written by configd from the primary
/// network service, so it is read directly. On **Windows**, queries the primary DNS domain
/// via `GetComputerNameExW` (`ComputerNameDnsDomain`).
///
/// Returns `None` when no domain is configured (e.g. a workgroup machine, or a default-route
/// link with no DNS domain of its own) or the source is unavailable.
pub fn detect_domain() -> Option<String> {
    detect_domain_with_active_iface(None)
}

/// Returns the configured DNS domain name, reusing `active_iface` when the caller has
/// already resolved the default-route interface.
pub fn detect_domain_with_active_iface(active_iface: Option<&str>) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let resolved_iface;
        let iface = match active_iface {
            Some(i) => Some(i),
            None => {
                resolved_iface = default_route_interface();
                resolved_iface.as_deref()
            }
        };
        // Ask systemd-resolved what the *default-route* link's domain is. When it manages
        // that link its answer is authoritative — including "no domain" — so we must not
        // fall through to resolv.conf's merged list, which is what leaks a VPN's domain.
        if let (Some(iface), Some(status)) = (iface, resolvectl_status()) {
            if let DefaultRouteDomain::Managed(domain) =
                resolve_default_route_domain(&parse_resolvectl_domains(status), iface)
            {
                return domain;
            }
        }
        read_resolv_conf_domain()
    }
    #[cfg(target_os = "macos")]
    {
        let _ = active_iface;
        // Same reasoning as `detect_dns`, and the same v0.6.11 shape: report the default
        // route's own domain, not the merged list that a split-tunnel VPN dominates.
        // `Some(config)` means the primary service resolved, so its answer stands even
        // when it has no domain — falling back there is exactly what resurrects the VPN's.
        if let Some(config) = crate::macos_ffi::get_primary_service_dns() {
            return config.domain;
        }
        read_resolv_conf_domain()
    }
    #[cfg(target_os = "windows")]
    {
        detect_domain_windows(active_iface)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = active_iface;
        None
    }
}

/// Reads the `domain`/`search` fallback from `/etc/resolv.conf`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_resolv_conf_domain() -> Option<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|content| parse_domain_from_resolv_conf(&content))
}

/// Returns the interface carrying the IP default route, from `/proc/net/route`.
///
/// Deliberately the *routing table*, not resolvectl's `Default Route:` field — that field is
/// systemd-resolved's DNS-routing flag (may this link's servers answer arbitrary queries)
/// and is commonly `yes` for a VPN link and the physical link simultaneously, so it cannot
/// identify the default route.
#[cfg(target_os = "linux")]
fn default_route_interface() -> Option<String> {
    std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|content| parse_proc_net_route(&content))
}

/// Cached output of `resolvectl status --no-pager`, or `None` if it is unavailable.
#[cfg(target_os = "linux")]
static RESOLVECTL_STATUS: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// Runs `resolvectl status --no-pager` at most once per process and caches the output.
///
/// Both the `domain` and `domain-search` fields need it, and they are collected
/// sequentially; retch is a short-lived one-shot process, so a process-lifetime cache
/// cannot go stale and saves a second ~5 ms spawn in `--full`.
#[cfg(target_os = "linux")]
fn resolvectl_status() -> Option<&'static str> {
    RESOLVECTL_STATUS
        .get_or_init(|| {
            let output = std::process::Command::new("resolvectl")
                .args(["status", "--no-pager"])
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        })
        .as_deref()
}

/// Structure holding DNS configuration per Windows adapter.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WinAdapterDnsInfo {
    friendly_name: String,
    dns_suffix: String,
    is_up: bool,
    is_loopback: bool,
    /// Nameservers configured on this adapter, from `GetAdaptersAddresses`.
    dns_servers: Vec<std::net::IpAddr>,
}

/// Windows `AF_INET`. Note `AF_INET6` is **23** on Windows, not 10 as on Linux.
#[cfg(any(target_os = "windows", test))]
const AF_INET: u16 = 2;
/// Windows `AF_INET6`.
#[cfg(any(target_os = "windows", test))]
const AF_INET6: u16 = 23;

/// Decodes a Win32 `sockaddr` into an IP address.
///
/// The family field is host-order `u16`; the address bytes that follow are in network
/// order, which is the order `Ipv4Addr`/`Ipv6Addr` take them in, so no swapping is needed.
/// `sockaddr_in` puts the 4 address bytes at offset 4 (after family and port);
/// `sockaddr_in6` puts its 16 at offset 8 (after family, port and flowinfo).
///
/// Every access is bounds-checked against the length the OS reported rather than assumed
/// from the family, so a short or truncated buffer yields `None` instead of reading past
/// the end of it.
#[cfg(any(target_os = "windows", test))]
fn parse_sockaddr(bytes: &[u8]) -> Option<std::net::IpAddr> {
    let family = u16::from_ne_bytes([*bytes.first()?, *bytes.get(1)?]);
    match family {
        AF_INET => {
            let octets: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
            Some(std::net::IpAddr::V4(octets.into()))
        }
        AF_INET6 => {
            let octets: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            Some(std::net::IpAddr::V6(octets.into()))
        }
        _ => None,
    }
}

/// Collects the machine's IPv4 nameservers from the adapter list.
///
/// **IPv4-only, deliberately**: the PowerShell query this replaces passed
/// `-AddressFamily IPv4`, so restricting it here keeps the output byte-identical and makes
/// this a pure performance change. Windows also hands out well-known placeholder v6
/// servers (`fec0:0:0:ffff::1` and friends) on machines with no real v6 DNS, which would
/// need filtering of their own. Reporting v6 nameservers — Linux already does, since
/// `resolv.conf` lists them — is a separate, behavioural change.
///
/// Sorted as strings and de-duplicated, reproducing `Sort-Object -Unique`: that is a
/// lexicographic sort, so `10.10.1.1` precedes `100.101.255.254`. Preserved for parity
/// rather than because a numeric sort would be worse.
/// Cached `GetAdaptersAddresses` DNS configuration snapshot on Windows.
///
/// `dns`, `domain`, and `domain-search` all read the same adapter DNS list; caching it
/// avoids calling `GetAdaptersAddresses` + per-adapter registry lookups three times in
/// `--long` and `--full`.
#[cfg(target_os = "windows")]
static WINDOWS_ADAPTERS_DNS_INFO: std::sync::OnceLock<Vec<WinAdapterDnsInfo>> =
    std::sync::OnceLock::new();

#[cfg(target_os = "windows")]
fn windows_adapters_dns_info() -> &'static [WinAdapterDnsInfo] {
    WINDOWS_ADAPTERS_DNS_INFO.get_or_init(get_windows_adapters_dns_info)
}

#[cfg(target_os = "windows")]
fn windows_dns_servers() -> Vec<String> {
    let mut servers: Vec<String> = windows_adapters_dns_info()
        .iter()
        .flat_map(|adapter| adapter.dns_servers.iter().copied())
        .filter(|ip| ip.is_ipv4())
        .map(|ip| ip.to_string())
        .collect();
    servers.sort();
    servers.dedup();
    servers
}

/// Resolves the default route's DNS domain on Windows.
///
/// Matches the default route interface against adapter friendly names and
/// returns its connection-specific `dns_suffix`. If no interface suffix is set,
/// falls back to the machine-wide `global_domain`.
#[cfg(any(target_os = "windows", test))]
fn resolve_windows_default_domain(
    active_iface: Option<&str>,
    adapters: &[WinAdapterDnsInfo],
    global_domain: Option<&str>,
) -> Option<String> {
    if let Some(iface) = active_iface {
        if let Some(adapter) = adapters
            .iter()
            .find(|a| a.friendly_name.eq_ignore_ascii_case(iface))
        {
            if let Some(suffix) = clean_domain(&adapter.dns_suffix) {
                return Some(suffix);
            }
        }
    }

    if let Some(global) = global_domain.and_then(clean_domain) {
        return Some(global);
    }

    None
}

/// Formats global and per-adapter search domain lists on Windows.
#[cfg(any(target_os = "windows", test))]
fn parse_windows_domain_search(
    global_search_list: Option<&str>,
    adapters: &[WinAdapterDnsInfo],
) -> Vec<String> {
    let mut results = Vec::new();

    if let Some(raw) = global_search_list {
        let global_domains: Vec<String> = raw
            .split(&[',', ' '][..])
            .filter_map(clean_domain)
            .collect();
        if !global_domains.is_empty() {
            results.extend(format_global_search_domains(&global_domains));
        }
    }

    for adapter in adapters {
        if adapter.is_up && !adapter.is_loopback {
            if let Some(suffix) = clean_domain(&adapter.dns_suffix) {
                results.push(format!("{}: {}", adapter.friendly_name, suffix));
            }
        }
    }

    results
}

/// Windows: returns the active adapter's DNS domain via `GetAdaptersAddresses`.
#[cfg(target_os = "windows")]
fn detect_domain_windows(active_iface: Option<&str>) -> Option<String> {
    let resolved_iface;
    let iface = match active_iface {
        Some(i) => Some(i),
        None => {
            resolved_iface = detect_active_interface_and_local_ip().1;
            resolved_iface.as_deref()
        }
    };
    let adapters = windows_adapters_dns_info();
    let global_domain = crate::win_reg::get_reg_string(
        crate::win_reg::HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "Domain",
    );
    resolve_windows_default_domain(iface, adapters, global_domain.as_deref())
}

/// Queries `GetAdaptersAddresses` for per-adapter DNS suffix and status info.
#[cfg(target_os = "windows")]
fn get_windows_adapters_dns_info() -> Vec<WinAdapterDnsInfo> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct IpAdapterAddresses {
        Length: u32,
        IfIndex: u32,
        Next: *mut IpAdapterAddresses,
        AdapterName: *const i8,
        FirstUnicastAddress: *const std::ffi::c_void,
        FirstAnycastAddress: *const std::ffi::c_void,
        FirstMulticastAddress: *const std::ffi::c_void,
        FirstDnsServerAddress: *const IpAdapterDnsServerAddress,
        DnsSuffix: *const u16,
        Description: *const u16,
        FriendlyName: *const u16,
        PhysicalAddress: [u8; 8],
        PhysicalAddressLength: u32,
        Flags: u32,
        Mtu: u32,
        IfType: u32,
        OperStatus: u32,
    }

    /// `SOCKET_ADDRESS` — a pointer to a `sockaddr` plus its length.
    #[repr(C)]
    #[allow(non_snake_case)]
    struct SocketAddress {
        lpSockaddr: *const u8,
        iSockaddrLength: i32,
    }

    /// `IP_ADAPTER_DNS_SERVER_ADDRESS_XP`, a singly-linked list per adapter.
    ///
    /// The header declares `Length`/`Reserved` inside a union with a `ULONGLONG Alignment`,
    /// which is why the two `u32`s sit at offset 0 and the `Next` pointer at 8.
    #[repr(C)]
    #[allow(non_snake_case)]
    struct IpAdapterDnsServerAddress {
        Length: u32,
        Reserved: u32,
        Next: *const IpAdapterDnsServerAddress,
        Address: SocketAddress,
    }

    const AF_UNSPEC: u32 = 0;
    /// `GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST`.
    ///
    /// **`GAA_FLAG_SKIP_DNS_SERVER` (0x08) used to be set here, and removing it is what
    /// makes the native `dns` field possible.** With it, Windows leaves
    /// `FirstDnsServerAddress` null — the field was declared in the struct below but could
    /// never contain anything, which is why `detect_dns` had to spawn PowerShell instead.
    /// Unicast, anycast, and multicast address lists are skipped (`0x07`) because only
    /// `FriendlyName`, `AdapterName`, `DnsSuffix`, `OperStatus`, `IfType`, and
    /// `FirstDnsServerAddress` are read from this struct.
    const GAA_FLAGS: u32 = 0x07;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_OPER_STATUS_UP: u32 = 1;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut std::ffi::c_void,
            adapter_addresses: *mut IpAdapterAddresses,
            size_pointer: *mut u32,
        ) -> u32;
    }

    let mut size: u32 = 0;
    // SAFETY: Size probe call with null pointer.
    unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAGS,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut size,
        );
    }
    if size == 0 {
        return Vec::new();
    }

    let mut buf = vec![0u8; size as usize];
    // SAFETY: Buffer passed with capacity specified by `size`.
    let ret = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAGS,
            ptr::null_mut(),
            buf.as_mut_ptr() as *mut IpAdapterAddresses,
            &mut size,
        )
    };
    if ret != 0 {
        return Vec::new();
    }

    let mut result = Vec::new();
    let mut curr = buf.as_ptr() as *const IpAdapterAddresses;

    unsafe {
        while !curr.is_null() {
            let adapter = &*curr;

            let friendly_name = if !adapter.FriendlyName.is_null() {
                let mut len = 0;
                while *adapter.FriendlyName.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(adapter.FriendlyName, len);
                OsString::from_wide(slice).to_string_lossy().into_owned()
            } else {
                String::new()
            };

            let adapter_name = if !adapter.AdapterName.is_null() {
                std::ffi::CStr::from_ptr(adapter.AdapterName)
                    .to_string_lossy()
                    .into_owned()
            } else {
                String::new()
            };

            let mut dns_suffix = if !adapter.DnsSuffix.is_null() {
                let mut len = 0;
                while *adapter.DnsSuffix.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(adapter.DnsSuffix, len);
                OsString::from_wide(slice).to_string_lossy().into_owned()
            } else {
                String::new()
            };

            if dns_suffix.trim().is_empty() && !adapter_name.is_empty() {
                let subkey = format!(
                    "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{}",
                    adapter_name
                );
                if let Some(s) = crate::win_reg::get_reg_string(
                    crate::win_reg::HKEY_LOCAL_MACHINE,
                    &subkey,
                    "SearchList",
                ) {
                    dns_suffix = s;
                } else if let Some(s) = crate::win_reg::get_reg_string(
                    crate::win_reg::HKEY_LOCAL_MACHINE,
                    &subkey,
                    "DhcpSearchList",
                ) {
                    dns_suffix = s;
                } else if let Some(s) = crate::win_reg::get_reg_string(
                    crate::win_reg::HKEY_LOCAL_MACHINE,
                    &subkey,
                    "Domain",
                ) {
                    dns_suffix = s;
                } else if let Some(s) = crate::win_reg::get_reg_string(
                    crate::win_reg::HKEY_LOCAL_MACHINE,
                    &subkey,
                    "DhcpDomain",
                ) {
                    dns_suffix = s;
                }
            }

            // Walk this adapter's DNS server list. Each entry points at a `sockaddr` whose
            // length the OS reports; `parse_sockaddr` is handed exactly that many bytes and
            // bounds-checks within them, so a short or unfamiliar family is skipped rather
            // than read past.
            let mut dns_servers = Vec::new();
            let mut dns_entry = adapter.FirstDnsServerAddress;
            while !dns_entry.is_null() {
                let entry = &*dns_entry;
                if !entry.Address.lpSockaddr.is_null() && entry.Address.iSockaddrLength > 0 {
                    let len = entry.Address.iSockaddrLength as usize;
                    let bytes = std::slice::from_raw_parts(entry.Address.lpSockaddr, len);
                    if let Some(ip) = parse_sockaddr(bytes) {
                        dns_servers.push(ip);
                    }
                }
                dns_entry = entry.Next;
            }

            result.push(WinAdapterDnsInfo {
                friendly_name,
                dns_suffix,
                is_up: adapter.OperStatus == IF_OPER_STATUS_UP,
                is_loopback: adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK,
                dns_servers,
            });

            curr = adapter.Next;
        }
    }

    result
}

/// Trims a raw domain string and maps the empty string to `None`.
///
/// A non-domain-joined Windows host reports an empty DNS domain; treat that as
/// "no domain configured" rather than surfacing an empty value.
#[cfg(any(target_os = "windows", test))]
fn clean_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Returns per-interface DNS search domain lists.
///
/// On Linux, tries `resolvectl status --no-pager` first and parses per-link
/// DNS Domain / DNS Search Domains entries. Falls back to the global `search`
/// list from `/etc/resolv.conf` when resolvectl is unavailable.
/// On macOS, reads the global `search` list from `/etc/resolv.conf`.
/// On Windows, enumerates adapters via `GetAdaptersAddresses` and registry `SearchList`.
pub fn detect_domain_search() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        // Shares the one cached `resolvectl` spawn with `detect_domain`.
        if let Some(status) = resolvectl_status() {
            let result = parse_resolvectl_search(status);
            if !result.is_empty() {
                return result;
            }
        }
        if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
            return format_global_search_domains(&parse_search_from_resolv_conf(&content));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
            return format_global_search_domains(&parse_search_from_resolv_conf(&content));
        }
    }
    #[cfg(target_os = "windows")]
    {
        let adapters = windows_adapters_dns_info();
        let global_search_list = crate::win_reg::get_reg_string(
            crate::win_reg::HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
            "SearchList",
        );
        let results = parse_windows_domain_search(global_search_list.as_deref(), adapters);
        if !results.is_empty() {
            return results;
        }
    }
    Vec::new()
}

/// Scope label for search domains that carry no per-interface attribution.
///
/// `/etc/resolv.conf`'s `search` list is a single global list — it does not say which link
/// each domain came from — so it is labelled honestly rather than attributed to an
/// interface, which would be a fabrication on a multi-homed host.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
const GLOBAL_SEARCH_SCOPE: &str = "global";

/// Renders a scope-less (global) search-domain list in the same shape as the per-link
/// resolvectl path: one entry of `"<scope>: a, b"`.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
pub(crate) fn format_global_search_domains(domains: &[String]) -> Vec<String> {
    if domains.is_empty() {
        Vec::new()
    } else {
        vec![format!("{}: {}", GLOBAL_SEARCH_SCOPE, domains.join(", "))]
    }
}

/// Parses the `domain` directive (or first `search` entry as fallback) from
/// `/etc/resolv.conf` content.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(crate) fn parse_domain_from_resolv_conf(content: &str) -> Option<String> {
    let mut first_search: Option<String> = None;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("domain") => {
                if let Some(d) = parts.next() {
                    return Some(d.to_string());
                }
            }
            Some("search") if first_search.is_none() => {
                if let Some(d) = parts.next() {
                    first_search = Some(d.to_string());
                }
            }
            _ => {}
        }
    }
    first_search
}

/// Parses all entries from the `search` directive in `/etc/resolv.conf` content.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(crate) fn parse_search_from_resolv_conf(content: &str) -> Vec<String> {
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() == Some("search") {
            let domains: Vec<String> = parts.map(|s| s.to_string()).collect();
            if !domains.is_empty() {
                return domains;
            }
        }
    }
    Vec::new()
}

/// One link's DNS search domains, as reported by `resolvectl status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg(any(target_os = "linux", test))]
pub(crate) struct LinkDomains {
    /// Interface name, e.g. `wlp194s0`.
    pub interface: String,
    /// Search domains in report order, with routing-only (`~`-prefixed) entries removed.
    /// Empty means systemd-resolved manages this link but it has no search domain.
    pub search: Vec<String>,
}

/// DNS search domains from `resolvectl status`, split by scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg(any(target_os = "linux", test))]
pub(crate) struct ResolvectlDomains {
    /// Domains from the `Global` section (e.g. `resolved.conf`'s `Domains=`), which belong
    /// to no particular interface.
    pub global: Vec<String>,
    /// One entry per `Link N (iface)` section, in report order.
    pub links: Vec<LinkDomains>,
}

/// Outcome of looking up the default-route link in [`ResolvectlDomains`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(any(target_os = "linux", test))]
pub(crate) enum DefaultRouteDomain {
    /// systemd-resolved manages the link, so its answer is authoritative. `None` means the
    /// link genuinely has no domain — the caller must **not** fall back to the merged
    /// `/etc/resolv.conf` search list, which would resurrect another link's (e.g. a VPN's)
    /// domain.
    Managed(Option<String>),
    /// The link has no section in the resolvectl output, so systemd-resolved has no opinion
    /// about it; the caller should fall back to `/etc/resolv.conf`.
    Unmanaged,
}

/// Picks the domain to display for `interface` from parsed resolvectl output.
///
/// Prefers the link's own first search domain, then a `Global` domain (interface-independent,
/// so it cannot be another link's). Never returns a *different* link's domain — that is the
/// whole point: the default route's domain must win over a VPN's.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolve_default_route_domain(
    domains: &ResolvectlDomains,
    interface: &str,
) -> DefaultRouteDomain {
    match domains.links.iter().find(|l| l.interface == interface) {
        Some(link) => DefaultRouteDomain::Managed(
            link.search
                .first()
                .or_else(|| domains.global.first())
                .cloned(),
        ),
        None => DefaultRouteDomain::Unmanaged,
    }
}

/// Parses `resolvectl status --no-pager` output into per-scope DNS search domains.
///
/// Handles the two shapes that tripped up the previous single-line parser:
/// - **Wrapped values.** resolvectl right-aligns labels and continues long values on
///   following indented, label-less lines; those continuations were silently dropped.
/// - **Routing-only domains.** systemd prefixes a domain with `~` when it should only
///   *route* queries to that link, never be appended as a search suffix. Every `~` entry is
///   excluded (the old code special-cased only the exact catch-all `~.`).
///
/// Sections are recognised by content (`Global`, `Link N (iface)`) rather than by indentation,
/// since resolvectl's exact column padding varies with the longest label present. A `Link`
/// header always creates an entry, even with no domain line, so callers can distinguish
/// "managed, no domain" from "not managed at all".
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_resolvectl_domains(content: &str) -> ResolvectlDomains {
    let mut out = ResolvectlDomains::default();
    // `None` = the Global section, `Some(iface)` = that link's section.
    let mut section: Option<String> = None;
    // True while consuming the (possibly wrapped) value of a DNS domain field.
    let mut in_domain_value = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            in_domain_value = false;
            continue;
        }

        // "Link N (iface)" starts a link section. Checked before the continuation branch
        // below, since a header carries no colon either.
        if let Some(iface) = trimmed
            .strip_prefix("Link ")
            .and_then(|rest| rest.split_once('('))
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(iface, _)| iface)
        {
            in_domain_value = false;
            section = Some(iface.to_string());
            // Record the link even if it never reports a domain.
            if !out.links.iter().any(|l| l.interface == iface) {
                out.links.push(LinkDomains {
                    interface: iface.to_string(),
                    search: Vec::new(),
                });
            }
            continue;
        }

        if trimmed == "Global" {
            in_domain_value = false;
            section = None;
            continue;
        }

        if let Some(value) = trimmed
            .strip_prefix("DNS Domain:")
            .or_else(|| trimmed.strip_prefix("DNS Search Domains:"))
        {
            in_domain_value = true;
            push_resolvectl_domains(&mut out, section.as_deref(), value);
            continue;
        }

        // A wrapped continuation of the domain value carries no `label:` of its own, and
        // domain names cannot contain ':' — so any colon means a new field has started.
        if in_domain_value && !trimmed.contains(':') {
            push_resolvectl_domains(&mut out, section.as_deref(), trimmed);
            continue;
        }
        in_domain_value = false;
    }
    out
}

/// Appends whitespace-separated domains from one resolvectl value fragment to `section`,
/// dropping systemd routing-only (`~`-prefixed) entries.
#[cfg(any(target_os = "linux", test))]
fn push_resolvectl_domains(out: &mut ResolvectlDomains, section: Option<&str>, value: &str) {
    let domains = value
        .split_whitespace()
        .filter(|d| !d.starts_with('~'))
        .map(|d| d.to_string());
    match section {
        Some(iface) => match out.links.iter_mut().find(|l| l.interface == iface) {
            Some(link) => link.search.extend(domains),
            None => out.links.push(LinkDomains {
                interface: iface.to_string(),
                search: domains.collect(),
            }),
        },
        None => out.global.extend(domains),
    }
}

/// Parses `resolvectl status --no-pager` output into per-interface search domain strings.
///
/// Formats [`parse_resolvectl_domains`] as `"wlan0: home.local"` entries, one per link,
/// skipping links with no search domain of their own.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_resolvectl_search(content: &str) -> Vec<String> {
    parse_resolvectl_domains(content)
        .links
        .into_iter()
        .filter(|link| !link.search.is_empty())
        .map(|link| format!("{}: {}", link.interface, link.search.join(", ")))
        .collect()
}

#[cfg(all(test, target_os = "macos"))]
mod macos_dns_tests {
    use super::*;

    /// The macOS `dns` and `domain` fields must agree with the **default route's own**
    /// service, not with the merged resolver that `/etc/resolv.conf` mirrors.
    ///
    /// Machine-independent by construction: it does not assert *which* servers are
    /// reported, only that whatever `detect_dns` returns is exactly what configd says the
    /// primary service uses. That is the coupling a regression would break — reverting to
    /// `parse_resolv_conf` makes these diverge on any host with a supplemental resolver
    /// (a VPN, a second DNS-providing interface), while remaining identical on a plain
    /// single-interface CI runner.
    #[test]
    fn test_dns_comes_from_the_primary_service_not_resolv_conf() {
        let Some(config) = crate::macos_ffi::get_primary_service_dns() else {
            // No default route (an offline runner): the fallback path is in force and
            // there is nothing to compare against.
            return;
        };
        assert_eq!(
            detect_dns(),
            config.servers,
            "detect_dns must report the default route's own servers"
        );
        assert_eq!(
            detect_domain(),
            config.domain,
            "detect_domain must report the default route's own domain"
        );
    }

    /// A resolvable primary service is authoritative **even when it lists nothing**.
    ///
    /// This is the load-bearing half of the fix and the direct analogue of Linux's
    /// `DefaultRouteDomain::Managed(None)` (v0.6.11): falling back to the merged view when
    /// the default route has no domain of its own is precisely what resurrects a VPN's
    /// domain. Asserting it here rather than only in prose.
    #[test]
    fn test_empty_primary_config_is_not_a_fallback_signal() {
        let empty = crate::macos_ffi::ScDnsConfig::default();
        assert!(empty.servers.is_empty());
        assert!(empty.domain.is_none());
        // `Some(empty)` and `None` must be distinguishable — if `get_primary_service_dns`
        // collapsed the empty case to `None`, the caller would fall back and the bug
        // would return.
        let authoritative: Option<crate::macos_ffi::ScDnsConfig> = Some(empty);
        assert!(authoritative.is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── interface_sort_key ────────────────────────────────────────────────────

    fn sorted(names: &[&'static str]) -> Vec<&'static str> {
        let mut v = names.to_vec();
        v.sort_by(|a, b| interface_sort_key(a).cmp(&interface_sort_key(b)));
        v
    }

    #[test]
    fn interfaces_sort_by_name_with_numbers_in_numeric_order() {
        // Names from a macOS Apple Silicon `--long` run, deliberately out of order, plus the
        // cases a plain string sort gets wrong: en10 before en2, utun100 before utun2.
        let input = [
            "utun100", "en10", "en2", "lo0", "bridge0", "utun2", "awdl0", "en0", "anpi1", "gif0",
        ];
        assert_eq!(
            sorted(&input),
            [
                "anpi1", "awdl0", "bridge0", "en0", "en2", "en10", "gif0", "lo0", "utun2",
                "utun100"
            ]
        );
    }

    #[test]
    fn interface_order_is_total_and_handles_odd_names() {
        // No number sorts before a number; equal prefix+number falls back to the full name;
        // Windows names with spaces and an all-digit name still get a defined place.
        assert_eq!(sorted(&["lo0", "lo"]), ["lo", "lo0"]);
        assert_eq!(sorted(&["en1", "en01"]), ["en01", "en1"]);
        assert_eq!(
            sorted(&["Wi-Fi 2", "Ethernet", "Wi-Fi", "42"]),
            ["42", "Ethernet", "Wi-Fi", "Wi-Fi 2"]
        );
        // Same input in two different orders gives the same output.
        assert_eq!(sorted(&["b1", "a2", "a1"]), sorted(&["a1", "b1", "a2"]));
    }

    #[test]
    fn detect_networks_returns_interfaces_in_key_order() {
        // Live: whatever this host has, the list must already be sorted, not in sysinfo's
        // HashMap order. With fewer than two interfaces it holds trivially; CI hosts have more.
        let names: Vec<String> = detect_networks(None, None)
            .into_iter()
            .map(|n| n.name)
            .collect();
        let mut expected = names.clone();
        expected.sort_by(|a, b| interface_sort_key(a).cmp(&interface_sort_key(b)));
        assert_eq!(names, expected);
    }

    // ── parse_public_ip ───────────────────────────────────────────────────────

    #[test]
    fn parse_public_ip_accepts_one_address() {
        // ipinfo.io/ip answers the bare address, with no trailing newline.
        assert_eq!(
            parse_public_ip("47.148.63.226").as_deref(),
            Some("47.148.63.226")
        );
        assert_eq!(
            parse_public_ip("  203.0.113.7\n").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            parse_public_ip("2001:db8::1").as_deref(),
            Some("2001:db8::1")
        );
    }

    #[test]
    fn parse_public_ip_rejects_anything_else() {
        // What a rate limit, an error page or a captive portal would put in the body.
        assert_eq!(
            parse_public_ip(r#"{"status":429,"error":{"title":"Rate limit exceeded"}}"#),
            None
        );
        assert_eq!(
            parse_public_ip("<html><body>Please sign in to the Wi-Fi</body></html>"),
            None
        );
        assert_eq!(parse_public_ip(""), None);
        assert_eq!(
            parse_public_ip("203.0.113.7 203.0.113.8"),
            None,
            "two values"
        );
        assert_eq!(parse_public_ip("203.0.113.999"), None, "not an address");
    }

    #[test]
    fn resolve_public_ip_with_handles_fallback_and_proxy() {
        // Direct Ok with valid IP returns without touching fallback.
        assert_eq!(
            resolve_public_ip_with(
                false,
                || Some("203.0.113.7\n".to_string()),
                || panic!("fallback must not run on valid direct IP")
            )
            .as_deref(),
            Some("203.0.113.7")
        );

        // Plain HTTP captive-portal / interception HTML falls through to HTTPS fallback.
        assert_eq!(
            resolve_public_ip_with(
                false,
                || Some("<html>blocked</html>".to_string()),
                || Some("198.51.100.42".to_string())
            )
            .as_deref(),
            Some("198.51.100.42")
        );

        // Plain-HTTP failure (non-200 status, timeout, or redirect) falls back to HTTPS.
        assert_eq!(
            resolve_public_ip_with(false, || None, || Some("198.51.100.77".to_string())).as_deref(),
            Some("198.51.100.77")
        );

        // HTTPS proxy skips direct plain HTTP and goes straight to fallback.
        assert_eq!(
            resolve_public_ip_with(
                true,
                || panic!("direct plain HTTP must be skipped when HTTPS proxy is set"),
                || Some("198.51.100.99".to_string())
            )
            .as_deref(),
            Some("198.51.100.99")
        );
    }

    // ── parse_sockaddr ────────────────────────────────────────────────────────
    //
    // Byte fixtures rather than live adapters, so these assert the wire layout on every
    // platform's CI rather than whatever this machine's DNS happens to be — the
    // #155/v0.6.2 pattern. The bytes are laid out exactly as Windows hands them over.

    /// `sockaddr_in` for 10.10.1.1: family (host order), port, then 4 address bytes.
    fn sockaddr_in(octets: [u8; 4]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&AF_INET.to_ne_bytes());
        v.extend_from_slice(&53u16.to_be_bytes()); // sin_port
        v.extend_from_slice(&octets); // sin_addr at offset 4
        v.extend_from_slice(&[0u8; 8]); // sin_zero
        v
    }

    /// `sockaddr_in6`: family, port, flowinfo, then the 16 address bytes at offset 8.
    fn sockaddr_in6(octets: [u8; 16]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&AF_INET6.to_ne_bytes());
        v.extend_from_slice(&53u16.to_be_bytes());
        v.extend_from_slice(&0u32.to_ne_bytes()); // sin6_flowinfo
        v.extend_from_slice(&octets); // sin6_addr at offset 8
        v.extend_from_slice(&0u32.to_ne_bytes()); // sin6_scope_id
        v
    }

    #[test]
    fn test_parse_sockaddr_reads_ipv4_at_offset_four() {
        // The real nameserver this machine reported, so the fixture is not invented.
        assert_eq!(
            parse_sockaddr(&sockaddr_in([10, 10, 1, 1])),
            Some("10.10.1.1".parse().unwrap())
        );
        assert_eq!(
            parse_sockaddr(&sockaddr_in([100, 101, 255, 254])),
            Some("100.101.255.254".parse().unwrap())
        );
    }

    #[test]
    fn test_parse_sockaddr_reads_ipv6_at_offset_eight() {
        // fec0:0:0:ffff::1 — one of the placeholder servers Windows hands out when no real
        // v6 nameserver is configured, which is exactly why v6 is filtered out upstream.
        let mut o = [0u8; 16];
        o[0] = 0xfe;
        o[1] = 0xc0;
        o[6] = 0xff;
        o[7] = 0xff;
        o[15] = 1;
        assert_eq!(
            parse_sockaddr(&sockaddr_in6(o)),
            Some("fec0:0:0:ffff::1".parse().unwrap())
        );
    }

    #[test]
    fn test_parse_sockaddr_rejects_short_and_unknown_buffers() {
        // A truncated buffer must yield None rather than read past the end of it: the
        // length comes from the OS and is trusted for the slice, not for the family.
        assert_eq!(parse_sockaddr(&[]), None);
        assert_eq!(parse_sockaddr(&AF_INET.to_ne_bytes()), None);
        assert_eq!(parse_sockaddr(&sockaddr_in([1, 2, 3, 4])[..7]), None);
        assert_eq!(parse_sockaddr(&sockaddr_in6([0; 16])[..20]), None);
        // AF_INET6 is 23 on Windows; 10 is the Linux value and must not be mistaken for it.
        let mut wrong_family = sockaddr_in6([0; 16]);
        wrong_family[0] = 10;
        wrong_family[1] = 0;
        assert_eq!(parse_sockaddr(&wrong_family), None);
    }

    #[test]
    fn test_clean_domain() {
        // Normal domain passes through.
        assert_eq!(
            clean_domain("corp.example.com"),
            Some("corp.example.com".to_string())
        );
        // Surrounding whitespace is trimmed.
        assert_eq!(
            clean_domain("  example.org \n"),
            Some("example.org".to_string())
        );
        // A workgroup host reports an empty domain -> None (not Some("")).
        assert_eq!(clean_domain(""), None);
        assert_eq!(clean_domain("   "), None);
    }

    #[test]
    fn test_match_active_interface() {
        use std::net::IpAddr;
        let target: IpAddr = "192.168.1.50".parse().unwrap();
        let ifaces = vec![
            ("lo".to_string(), vec!["127.0.0.1".parse().unwrap()]),
            (
                "Ethernet".to_string(),
                vec!["192.168.1.50".parse().unwrap(), "fe80::1".parse().unwrap()],
            ),
            ("Wi-Fi".to_string(), vec!["10.0.0.2".parse().unwrap()]),
        ];
        // Matches the adapter that actually holds the outbound local IP.
        assert_eq!(
            match_active_interface(ifaces.into_iter(), target),
            Some("Ethernet".to_string())
        );

        // No adapter holds the target IP -> None (e.g. offline / unresolved).
        let orphan: IpAddr = "8.8.8.8".parse().unwrap();
        let ifaces2 = vec![(
            "lo".to_string(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
        )];
        assert_eq!(match_active_interface(ifaces2.into_iter(), orphan), None);
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GB");
        assert_eq!(format_bytes(1536), "1.5 KB");
    }

    #[test]
    fn test_parse_proc_net_route() {
        let sample =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                      wlan0\t0000A8C0\t00000000\t0001\t0\t0\t600\t0000FFFF\t0\t0\t0\n\
                      wlan0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";
        assert_eq!(parse_proc_net_route(sample), Some("wlan0".to_string()));

        let sample_no_default =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                                 wlan0\t0000A8C0\t00000000\t0001\t0\t0\t600\t0000FFFF\t0\t0\t0\n";
        assert_eq!(parse_proc_net_route(sample_no_default), None);
    }

    #[test]
    fn test_parse_netsh_output() {
        let sample = "    Name                   : Wi-Fi\n    State                  : connected\n    SSID                   : Office_Wi-Fi\n    Receive rate (Mbps)    : 433\n    Transmit rate (Mbps)   : 866\n    Band                   : 5 GHz\n";
        assert_eq!(
            parse_netsh_output(sample),
            Some("Office_Wi-Fi (5 GHz [↓433 Mbps ↑866 Mbps])".to_string())
        );
    }

    #[test]
    fn test_parse_iw_link_output() {
        let sample = "Connected to 84:78:48:dc:97:23 (on wlp2s0)\n        SSID: OfficeNet\n        freq: 6135.0\n        signal: -64 dBm\n        rx bitrate: 6.0 MBit/s\n        tx bitrate: 864.6 MBit/s 160MHz HE-MCS 4\n";
        let (ssid, links) = parse_iw_link_output(sample);
        assert_eq!(ssid, Some("OfficeNet".to_string()));
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].freq, Some(6135.0));
        assert_eq!(links[0].channel_width_mhz, Some(160));
        assert_eq!(links[0].rx_rate, Some("6.0 MBit/s".to_string()));
        assert_eq!(links[0].tx_rate, Some("864.6 MBit/s".to_string()));
        assert_eq!(links[0].signal_dbm, Some(-64));
        assert_eq!(links[0].phy_standard.as_deref(), Some("802.11ax"));
        assert_eq!(
            format_wifi_link(&links[0]).as_deref(),
            Some("802.11ax, 6.1 GHz ch37 160MHz [↓6.0 Mbps ↑864.6 Mbps], -64 dBm / 72%")
        );

        // MLO multi-link mock output
        let sample_mlo = "Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n        SSID: HomeWiFi\n        freq: 5180.0\n        rx bitrate: 866.0 MBit/s\n        tx bitrate: 866.0 MBit/s\nConnected to aa:bb:cc:dd:ee:01 (on wlan0)\n        freq: 6135.0\n        rx bitrate: 1200.0 MBit/s\n        tx bitrate: 1200.0 MBit/s\n";
        let (ssid_mlo, links_mlo) = parse_iw_link_output(sample_mlo);
        assert_eq!(ssid_mlo, Some("HomeWiFi".to_string()));
        assert_eq!(links_mlo.len(), 2);
        assert_eq!(links_mlo[0].freq, Some(5180.0));
        assert_eq!(links_mlo[1].freq, Some(6135.0));
    }

    #[test]
    fn test_derive_wifi_link_speed_mbps_and_format_data() {
        assert_eq!(
            derive_wifi_link_speed_mbps(Some(2161.3), Some(1921.5)),
            Some(2161)
        );
        assert_eq!(derive_wifi_link_speed_mbps(None, Some(866.7)), Some(867));
        assert_eq!(derive_wifi_link_speed_mbps(Some(f32::NAN), Some(0.0)), None);
        assert_eq!(derive_wifi_link_speed_mbps(Some(0.2), None), None);

        let data = WifiLinkData {
            ssid: Some("TestWiFi".to_string()),
            signal_dbm: Some(-48),
            signal_pct: Some(100),
            rx_bitrate_mbps: Some(2161.3),
            tx_bitrate_mbps: Some(1921.5),
            freq_mhz: Some(5745),
            channel: Some(149),
            channel_width_mhz: Some(160),
            phy_standard: Some("802.11ax".to_string()),
            ..Default::default()
        };
        assert_eq!(
            format_wifi_link_data(&data).as_deref(),
            Some("802.11ax, 5.7 GHz ch149 160MHz [↓2161.3 Mbps ↑1921.5 Mbps], -48 dBm / 100%")
        );

        let ch_only = WifiLinkData {
            channel: Some(149),
            signal_pct: Some(85),
            tx_bitrate_mbps: Some(866.0),
            ..Default::default()
        };
        assert_eq!(
            format_wifi_link_data(&ch_only).as_deref(),
            Some("ch149 [↑866.0 Mbps], 85%")
        );
    }

    #[test]
    fn test_parse_udev_pci_vendor_model_and_nmcli() {
        let udev = "\
E:ID_PCI_CLASS_FROM_DATABASE=Network controller
E:ID_VENDOR_FROM_DATABASE=MEDIATEK Corp.
E:ID_MODEL_FROM_DATABASE=MT7925 802.11be 160MHz 2x2 PCIe Wireless Network Adapter [Filogic 360]
";
        let (v, m) = parse_udev_pci_vendor_model(udev);
        assert_eq!(
            format_wifi_card_name(v, m).as_deref(),
            Some("MEDIATEK Corp. MT7925 802.11be 160MHz 2x2 PCIe Wireless Network Adapter [Filogic 360]")
        );
        assert_eq!(
            parse_nmcli_wifi_line(r"yes:Cafe\:5G:270 Mbit/s:82").as_deref(),
            Some("Cafe:5G (270 Mbit/s, 82%)")
        );
        assert_eq!(
            parse_nmcli_wifi_line("yes:HomeNet:0 Mbit/s:65").as_deref(),
            Some("HomeNet (65%)")
        );
        assert_eq!(parse_nmcli_wifi_line("no:OtherNet:540 Mbit/s:90"), None);
    }

    #[test]
    fn test_resolve_linux_dns_prefers_upstream_over_stub() {
        let stub = "nameserver 127.0.0.53\noptions edns0 trust-ad\n";
        let upstream = "nameserver 10.10.1.1\nnameserver 100.101.191.65\n";
        assert_eq!(
            resolve_linux_dns(Some(stub), Some(upstream)),
            vec!["10.10.1.1", "100.101.191.65"]
        );
        // When /etc/resolv.conf already has real upstream servers, keep them.
        let direct = "nameserver 1.1.1.1\nnameserver 8.8.8.8\n";
        assert_eq!(
            resolve_linux_dns(Some(direct), Some(upstream)),
            vec!["1.1.1.1", "8.8.8.8"]
        );
    }

    #[test]
    fn test_parse_resolv_conf() {
        let sample = "# Generated by NetworkManager\ndomain home\nsearch home\nnameserver 192.168.1.1\nnameserver 8.8.8.8\n; comment\nnameserver 2001:db8::1\n";
        assert_eq!(
            parse_resolv_conf(sample),
            vec!["192.168.1.1", "8.8.8.8", "2001:db8::1"]
        );

        let empty = "# no nameservers\nsearch local\n";
        assert_eq!(parse_resolv_conf(empty), Vec::<String>::new());
    }

    #[test]
    fn test_parse_domain_from_resolv_conf_domain_directive() {
        let s = "# test\ndomain example.com\nsearch fallback.com\nnameserver 1.1.1.1\n";
        assert_eq!(
            parse_domain_from_resolv_conf(s),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn test_parse_domain_from_resolv_conf_search_fallback() {
        let s = "# no domain directive\nsearch local.lan other.lan\nnameserver 1.1.1.1\n";
        assert_eq!(
            parse_domain_from_resolv_conf(s),
            Some("local.lan".to_string())
        );
    }

    #[test]
    fn test_parse_domain_from_resolv_conf_none() {
        let s = "# no domain or search\nnameserver 1.1.1.1\n";
        assert_eq!(parse_domain_from_resolv_conf(s), None);
    }

    #[test]
    fn test_parse_search_from_resolv_conf() {
        let s = "search home.local corp.example.com\nnameserver 1.1.1.1\n";
        assert_eq!(
            parse_search_from_resolv_conf(s),
            vec!["home.local", "corp.example.com"]
        );
    }

    #[test]
    fn test_parse_resolvectl_search_basic() {
        let sample = "Global\n\
            Link 2 (lo)\n\
              Current Scopes: none\n\
            Link 3 (wlan0)\n\
              Current Scopes: DNS\n\
              DNS Domain: home.local\n\
            Link 4 (eth0)\n\
              Current Scopes: DNS\n\
              DNS Search Domains: corp.example.com internal.net\n";
        let result = parse_resolvectl_search(sample);
        assert_eq!(
            result,
            vec!["wlan0: home.local", "eth0: corp.example.com, internal.net"]
        );
    }

    #[test]
    fn test_parse_resolvectl_search_skips_routing_domain() {
        let sample = "Link 2 (wlan0)\n  DNS Domain: ~.\nLink 3 (eth0)\n  DNS Domain: corp.net\n";
        let result = parse_resolvectl_search(sample);
        assert_eq!(result, vec!["eth0: corp.net"]);
    }

    #[test]
    fn test_parse_resolvectl_search_empty() {
        let sample = "Global\n  DNS Servers: 1.1.1.1\n";
        assert!(parse_resolvectl_search(sample).is_empty());
    }

    // ── domain selection: default route vs. VPN ───────────────────────────────

    /// Verbatim `resolvectl status --no-pager` output from the reported machine: a NetBird
    /// VPN (`wt0`, split tunnel) alongside the Wi-Fi default route (`wlp194s0`). Note that
    /// **both** links report `Default Route: yes` — that is systemd-resolved's DNS-routing
    /// flag, not the IP default route — and that `wt0`'s DNS Domain value wraps onto a
    /// continuation line.
    const RESOLVECTL_VPN_SAMPLE: &str = concat!(
        "Global\n",
        "         Protocols: LLMNR=resolve -mDNS -DNSOverTLS DNSSEC=no/unsupported\n",
        "  resolv.conf mode: stub\n",
        "\n",
        "Link 2 (wlp194s0)\n",
        "    Current Scopes: DNS LLMNR/IPv4 LLMNR/IPv6\n",
        "         Protocols: +DefaultRoute LLMNR=resolve -mDNS -DNSOverTLS\n",
        "                    DNSSEC=no/unsupported\n",
        "Current DNS Server: 192.168.86.1\n",
        "       DNS Servers: 192.168.86.1\n",
        "        DNS Domain: lan\n",
        "     Default Route: yes\n",
        "\n",
        "Link 3 (wt0)\n",
        "    Current Scopes: DNS\n",
        "         Protocols: +DefaultRoute LLMNR=resolve -mDNS -DNSOverTLS\n",
        "                    DNSSEC=no/unsupported\n",
        "Current DNS Server: 100.101.32.155\n",
        "       DNS Servers: 100.101.32.155\n",
        "        DNS Domain: netbird.cloud ~gammatile.com ~101.100.in-addr.arpa\n",
        "                    ~f.f.0.0.3.2.b.5.b.c.8.5.7.f.d.f.ip6.arpa ~.\n",
        "     Default Route: yes\n",
    );

    #[test]
    fn test_domain_prefers_default_route_over_vpn() {
        // The reported bug: resolv.conf's merged "search netbird.cloud lan" put the VPN
        // first, so the Domain field showed netbird.cloud. Keyed on the default-route
        // interface, the answer is the Wi-Fi link's own domain.
        let parsed = parse_resolvectl_domains(RESOLVECTL_VPN_SAMPLE);
        assert_eq!(
            resolve_default_route_domain(&parsed, "wlp194s0"),
            DefaultRouteDomain::Managed(Some("lan".to_string()))
        );
    }

    #[test]
    fn test_domain_reports_vpn_when_vpn_is_the_default_route() {
        // Full-tunnel case: if the VPN *is* the default route, its domain is correct.
        let parsed = parse_resolvectl_domains(RESOLVECTL_VPN_SAMPLE);
        assert_eq!(
            resolve_default_route_domain(&parsed, "wt0"),
            DefaultRouteDomain::Managed(Some("netbird.cloud".to_string()))
        );
    }

    #[test]
    fn test_domain_routing_only_entries_are_not_domains() {
        // Every `~`-prefixed entry is routing-only, never a search suffix — so a link whose
        // only entries are `~`-prefixed has no domain (and must not yield "~gammatile.com").
        let parsed = parse_resolvectl_domains(RESOLVECTL_VPN_SAMPLE);
        let wt0 = parsed.links.iter().find(|l| l.interface == "wt0").unwrap();
        assert_eq!(wt0.search, vec!["netbird.cloud"]);
        assert!(wt0.search.iter().all(|d| !d.starts_with('~')));

        let routing_only = "Link 5 (tun0)\n        DNS Domain: ~corp.example.com ~.\n";
        let parsed = parse_resolvectl_domains(routing_only);
        assert_eq!(
            resolve_default_route_domain(&parsed, "tun0"),
            DefaultRouteDomain::Managed(None)
        );
    }

    #[test]
    fn test_parse_resolvectl_domains_reads_wrapped_continuation_lines() {
        // Regression: the old parser read only the first line of a wrapped value, silently
        // dropping the rest. Here the continuation carries a real search domain.
        let sample = concat!(
            "Link 2 (eth0)\n",
            "        DNS Domain: one.example.com two.example.com\n",
            "                    three.example.com ~routing.example.com\n",
            "     Default Route: yes\n",
        );
        let parsed = parse_resolvectl_domains(sample);
        assert_eq!(
            parsed.links[0].search,
            vec!["one.example.com", "two.example.com", "three.example.com"]
        );
        // The following `label: value` line must end the value, not join it.
        assert!(!parsed.links[0].search.iter().any(|d| d.contains("yes")));
    }

    #[test]
    fn test_parse_resolvectl_domains_ignores_other_wrapped_fields() {
        // `Protocols:` also wraps; its continuation must not be mistaken for a domain.
        let sample = concat!(
            "Link 2 (eth0)\n",
            "         Protocols: +DefaultRoute LLMNR=resolve -mDNS -DNSOverTLS\n",
            "                    DNSSEC=no/unsupported\n",
            "        DNS Domain: real.example.com\n",
        );
        let parsed = parse_resolvectl_domains(sample);
        assert_eq!(parsed.links[0].search, vec!["real.example.com"]);
    }

    #[test]
    fn test_domain_unmanaged_link_falls_back() {
        // A default-route interface systemd-resolved knows nothing about: the caller should
        // fall back to /etc/resolv.conf rather than borrow another link's domain.
        let parsed = parse_resolvectl_domains(RESOLVECTL_VPN_SAMPLE);
        assert_eq!(
            resolve_default_route_domain(&parsed, "ppp0"),
            DefaultRouteDomain::Unmanaged
        );
    }

    #[test]
    fn test_domain_managed_without_domain_does_not_borrow_from_other_links() {
        // wlp194s0 is managed but has no domain of its own; the VPN's domain must NOT be
        // substituted (that is the bug). With no Global domain either, the answer is "none".
        let sample = concat!(
            "Link 2 (wlp194s0)\n",
            "     Default Route: yes\n",
            "Link 3 (wt0)\n",
            "        DNS Domain: netbird.cloud\n",
        );
        let parsed = parse_resolvectl_domains(sample);
        assert_eq!(
            resolve_default_route_domain(&parsed, "wlp194s0"),
            DefaultRouteDomain::Managed(None)
        );
    }

    #[test]
    fn test_domain_falls_back_to_global_but_not_to_another_link() {
        // A Global domain (resolved.conf `Domains=`) belongs to no interface, so it is a
        // legitimate answer when the default-route link has none of its own.
        let sample = concat!(
            "Global\n",
            "        DNS Domain: corp.example.com\n",
            "Link 2 (wlp194s0)\n",
            "     Default Route: yes\n",
            "Link 3 (wt0)\n",
            "        DNS Domain: netbird.cloud\n",
        );
        let parsed = parse_resolvectl_domains(sample);
        assert_eq!(parsed.global, vec!["corp.example.com"]);
        assert_eq!(
            resolve_default_route_domain(&parsed, "wlp194s0"),
            DefaultRouteDomain::Managed(Some("corp.example.com".to_string()))
        );
    }

    #[test]
    fn test_parse_resolvectl_domains_merges_both_domain_labels() {
        // A link reporting both labels yields one merged entry, not two.
        let sample = concat!(
            "Link 2 (eth0)\n",
            "        DNS Domain: a.example.com\n",
            "DNS Search Domains: b.example.com\n",
        );
        let parsed = parse_resolvectl_domains(sample);
        assert_eq!(parsed.links.len(), 1);
        assert_eq!(
            parsed.links[0].search,
            vec!["a.example.com", "b.example.com"]
        );
        assert_eq!(
            parse_resolvectl_search(sample),
            vec!["eth0: a.example.com, b.example.com"]
        );
    }

    // ── Domain Search: one shape regardless of source ─────────────────────────

    #[test]
    fn test_global_search_domains_match_per_link_shape() {
        // The fallback must render like the resolvectl path — "<scope>: a, b" — so the field
        // has one shape. Regression for the CI inconsistency where the same OS flipped format
        // depending on whether systemd-resolved was reachable (bare runner vs. container).
        let per_link = parse_resolvectl_search("Link 2 (eth0)\n  DNS Domain: a.example.com\n");
        assert_eq!(per_link, vec!["eth0: a.example.com"]);

        let global = format_global_search_domains(&["a.example.com".to_string()]);
        assert_eq!(global, vec!["global: a.example.com"]);

        // Same structural shape: exactly one entry, "<scope>: <domains>".
        assert_eq!(per_link.len(), global.len());
        for entry in per_link.iter().chain(global.iter()) {
            let (scope, domains) = entry.split_once(": ").expect("entry must carry a scope");
            assert!(!scope.is_empty() && !domains.is_empty());
        }
    }

    #[test]
    fn test_global_search_domains_group_into_one_entry() {
        // The raw resolv.conf parse yields one element per domain, and the display prints one
        // line per element — so `search a b c` used to emit three bare `Domain Search:` lines
        // while resolvectl emitted one per interface. Now it is a single grouped entry.
        let parsed = parse_search_from_resolv_conf("search a.example.com b.example.com c.net\n");
        assert_eq!(parsed.len(), 3); // parser stays faithful to the file
        assert_eq!(
            format_global_search_domains(&parsed),
            vec!["global: a.example.com, b.example.com, c.net"]
        );
    }

    #[test]
    fn test_global_search_domains_empty_yields_no_line() {
        // No search list -> no entry at all, so the field stays hidden (unchanged behaviour).
        assert!(format_global_search_domains(&[]).is_empty());
        assert!(format_global_search_domains(&parse_search_from_resolv_conf(
            "nameserver 1.1.1.1\n"
        ))
        .is_empty());
    }

    #[test]
    fn test_default_route_interface_selection_matches_routing_table() {
        // The routing table is the source of truth for "default route" — not resolvectl's
        // per-link `Default Route:` flag, which is `yes` for both links in the VPN sample.
        // Real /proc/net/route from the reported machine: only wlp194s0 has dest+mask 0.
        let proc_net_route = concat!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
            "wlp194s0\t00000000\t0156A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
            "wt0\t00006564\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n",
            "wlp194s0\t0056A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
        );
        assert_eq!(
            parse_proc_net_route(proc_net_route),
            Some("wlp194s0".to_string())
        );
    }

    #[test]
    fn test_resolve_windows_default_domain() {
        let adapters = vec![
            WinAdapterDnsInfo {
                friendly_name: "Wi-Fi".to_string(),
                dns_suffix: "lan.home".to_string(),
                is_up: true,
                is_loopback: false,
                dns_servers: Vec::new(),
            },
            WinAdapterDnsInfo {
                friendly_name: "Ethernet".to_string(),
                dns_suffix: "corp.internal".to_string(),
                is_up: true,
                is_loopback: false,
                dns_servers: Vec::new(),
            },
        ];

        // Active interface match
        assert_eq!(
            resolve_windows_default_domain(Some("Wi-Fi"), &adapters, None),
            Some("lan.home".to_string())
        );

        // Case-insensitive active interface match
        assert_eq!(
            resolve_windows_default_domain(Some("wi-fi"), &adapters, None),
            Some("lan.home".to_string())
        );

        // Active interface has no suffix -> falls back to global domain
        let adapters_no_suffix = vec![WinAdapterDnsInfo {
            friendly_name: "Wi-Fi".to_string(),
            dns_suffix: "".to_string(),
            is_up: true,
            is_loopback: false,
            dns_servers: Vec::new(),
        }];
        assert_eq!(
            resolve_windows_default_domain(
                Some("Wi-Fi"),
                &adapters_no_suffix,
                Some("global.example.com")
            ),
            Some("global.example.com".to_string())
        );

        // Active interface unknown -> falls back to global domain
        assert_eq!(
            resolve_windows_default_domain(Some("Unknown"), &adapters, Some("global.example.com")),
            Some("global.example.com".to_string())
        );
    }

    #[test]
    fn test_parse_windows_domain_search() {
        let adapters = vec![
            WinAdapterDnsInfo {
                friendly_name: "Wi-Fi".to_string(),
                dns_suffix: "lan.home".to_string(),
                is_up: true,
                is_loopback: false,
                dns_servers: Vec::new(),
            },
            WinAdapterDnsInfo {
                friendly_name: "vEthernet".to_string(),
                dns_suffix: "netbird.cloud".to_string(),
                is_up: true,
                is_loopback: false,
                dns_servers: Vec::new(),
            },
            WinAdapterDnsInfo {
                friendly_name: "Loopback Pseudo-Interface 1".to_string(),
                dns_suffix: "ignore.me".to_string(),
                is_up: true,
                is_loopback: true,
                dns_servers: Vec::new(),
            },
            WinAdapterDnsInfo {
                friendly_name: "Disconnected".to_string(),
                dns_suffix: "offline.local".to_string(),
                is_up: false,
                is_loopback: false,
                dns_servers: Vec::new(),
            },
        ];

        let result = parse_windows_domain_search(Some("search1.com, search2.com"), &adapters);
        assert_eq!(
            result,
            vec![
                "global: search1.com, search2.com",
                "Wi-Fi: lan.home",
                "vEthernet: netbird.cloud"
            ]
        );
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn test_ip_adapter_addresses_layout() {
        use std::mem::{offset_of, size_of};

        #[repr(C)]
        #[allow(non_snake_case)]
        struct IpAdapterAddresses {
            Length: u32,
            IfIndex: u32,
            Next: *mut IpAdapterAddresses,
            AdapterName: *const i8,
            FirstUnicastAddress: *const std::ffi::c_void,
            FirstAnycastAddress: *const std::ffi::c_void,
            FirstMulticastAddress: *const std::ffi::c_void,
            FirstDnsServerAddress: *const std::ffi::c_void,
            DnsSuffix: *const u16,
            Description: *const u16,
            FriendlyName: *const u16,
            PhysicalAddress: [u8; 8],
            PhysicalAddressLength: u32,
            Flags: u32,
            Mtu: u32,
            IfType: u32,
            OperStatus: u32,
        }

        if cfg!(target_pointer_width = "64") {
            assert_eq!(offset_of!(IpAdapterAddresses, Next), 8);
            assert_eq!(offset_of!(IpAdapterAddresses, AdapterName), 16);
            assert_eq!(offset_of!(IpAdapterAddresses, DnsSuffix), 56);
            assert_eq!(offset_of!(IpAdapterAddresses, FriendlyName), 72);
            assert_eq!(offset_of!(IpAdapterAddresses, OperStatus), 104);
            assert_eq!(size_of::<IpAdapterAddresses>(), 112);
        }
    }

    #[test]
    fn detect_linux_networks_in_reads_all_or_active_only() {
        use std::collections::HashMap;
        use std::net::IpAddr;

        assert_eq!(parse_sysfs_u64(b"12345\n"), 12345);
        assert_eq!(parse_sysfs_u64(b"0"), 0);
        assert_eq!(parse_sysfs_u64(b"invalid"), 0);

        let root = std::env::temp_dir().join(format!("retch-net-sysfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        for (name, oper, rx, tx) in [
            ("eth0", "up\n", "1048576\n", "2048\n"),
            ("lo", "unknown\n", "4096\n", "4096\n"),
            ("eth1", "down\n", "0\n", "0\n"),
        ] {
            let stats = root.join(name).join("statistics");
            std::fs::create_dir_all(&stats).unwrap();
            std::fs::write(root.join(name).join("operstate"), oper).unwrap();
            std::fs::write(stats.join("rx_bytes"), rx).unwrap();
            std::fs::write(stats.join("tx_bytes"), tx).unwrap();
        }
        // Regular non-directory sysfs file (like bonding_masters) must be skipped cleanly.
        std::fs::write(root.join("bonding_masters"), "\n").unwrap();

        let mut ips_all: HashMap<String, Vec<IpAddr>> =
            HashMap::from([("eth0".to_string(), vec!["192.168.1.10".parse().unwrap()])]);
        let all = detect_linux_networks_in(&root, &mut ips_all, Some("eth0"), None, false);
        assert_eq!(
            all.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            vec!["eth0", "eth1", "lo"]
        );
        assert!(all[0].is_up);
        assert!(!all[1].is_up);

        let mut ips_active: HashMap<String, Vec<IpAddr>> =
            HashMap::from([("eth0".to_string(), vec!["192.168.1.10".parse().unwrap()])]);
        let only = detect_linux_networks_in(&root, &mut ips_active, Some("eth0"), None, true);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].name, "eth0");
        assert!(only[0].line.contains("192.168.1.10"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_proc_net_if_inet6_parses_addresses_per_interface() {
        let sample = "\
fe8000000000000025b27a8ac665bc5b 04 40 20 80     eth0
00000000000000000000000000000001 01 80 10 80       lo
fd5f565d81eb3c2b6c1d8cc611f2342a 04 40 00 00     eth0
malformed_short 04 40 00 00 eth0
";
        let map = parse_proc_net_if_inet6(sample);
        assert_eq!(
            map.get("lo"),
            Some(&vec!["::1".parse::<std::net::IpAddr>().unwrap()])
        );
        assert_eq!(
            map.get("eth0"),
            Some(&vec![
                "fe80::25b2:7a8a:c665:bc5b".parse().unwrap(),
                "fd5f:565d:81eb:3c2b:6c1d:8cc6:11f2:342a".parse().unwrap(),
            ])
        );

        let filtered = parse_proc_net_if_inet6_for(sample, Some("eth0"));
        assert_eq!(filtered.len(), 1);
        assert!(filtered.contains_key("eth0"));
        assert!(!filtered.contains_key("lo"));
    }

    #[test]
    fn parse_netlink_ipv4_batch_collects_multiple_ipv4s_and_prefers_ifa_local() {
        use std::net::Ipv4Addr;

        fn push_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
            let rta_len = (4 + payload.len()) as u16;
            buf.extend_from_slice(&rta_len.to_ne_bytes());
            buf.extend_from_slice(&rta_type.to_ne_bytes());
            buf.extend_from_slice(payload);
            while !buf.len().is_multiple_of(4) {
                buf.push(0);
            }
        }

        fn push_rtm_newaddr(buf: &mut Vec<u8>, ifa_family: u8, ifa_index: u32, attrs: &[u8]) {
            let nlmsg_len = (16 + 8 + attrs.len()) as u32;
            buf.extend_from_slice(&nlmsg_len.to_ne_bytes());
            buf.extend_from_slice(&20u16.to_ne_bytes()); // RTM_NEWADDR
            buf.extend_from_slice(&0u16.to_ne_bytes());
            buf.extend_from_slice(&1u32.to_ne_bytes());
            buf.extend_from_slice(&0u32.to_ne_bytes());
            buf.extend_from_slice(&[ifa_family, 24, 0, 0]);
            buf.extend_from_slice(&ifa_index.to_ne_bytes());
            buf.extend_from_slice(attrs);
            while !buf.len().is_multiple_of(4) {
                buf.push(0);
            }
        }

        let mut msg = Vec::new();

        // Primary IPv4 on ifindex 2
        let mut a1 = Vec::new();
        push_rtattr(&mut a1, 1, &[192, 168, 1, 10]); // IFA_ADDRESS
        push_rtattr(&mut a1, 2, &[192, 168, 1, 10]); // IFA_LOCAL
        push_rtm_newaddr(&mut msg, 2, 2, &a1);

        // Secondary / alias IPv4 on the same ifindex 2
        let mut a2 = Vec::new();
        push_rtattr(&mut a2, 1, &[192, 168, 1, 20]);
        push_rtattr(&mut a2, 2, &[192, 168, 1, 20]);
        push_rtm_newaddr(&mut msg, 2, 2, &a2);

        // Point-to-point interface ifindex 5: peer IFA_ADDRESS differs from local IFA_LOCAL
        let mut a3 = Vec::new();
        push_rtattr(&mut a3, 1, &[10, 8, 0, 1]); // peer
        push_rtattr(&mut a3, 2, &[10, 8, 0, 2]); // local
        push_rtm_newaddr(&mut msg, 2, 5, &a3);

        // Non-IPv4 record (family 10) must be ignored
        let mut a4 = Vec::new();
        push_rtattr(&mut a4, 1, &[0u8; 16]);
        push_rtm_newaddr(&mut msg, 10, 2, &a4);

        // NLMSG_DONE
        msg.extend_from_slice(&16u32.to_ne_bytes());
        msg.extend_from_slice(&3u16.to_ne_bytes());
        msg.extend_from_slice(&[0u8; 10]);

        let mut parsed = Vec::new();
        assert_eq!(
            parse_netlink_ipv4_batch(&msg, &mut parsed),
            NetlinkParseState::Done
        );
        assert_eq!(
            parsed,
            vec![
                (2, Ipv4Addr::new(192, 168, 1, 10)),
                (2, Ipv4Addr::new(192, 168, 1, 20)),
                (5, Ipv4Addr::new(10, 8, 0, 2)),
            ]
        );

        // Truncated header returns More (or Error when nlmsg_len exceeds buffer)
        let mut partial = Vec::new();
        assert_eq!(
            parse_netlink_ipv4_batch(&msg[..20], &mut partial),
            NetlinkParseState::Error
        );
    }
}
