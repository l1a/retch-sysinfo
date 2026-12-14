// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lightweight plain-HTTP/1.1 client with IPv4-first DNS resolution and `curl` fallback.
//!
//! Used by best-effort network probes (`weather`, `public-ip`) to avoid spawning `curl`
//! and performing TLS handshakes in the common direct-connection path while preserving
//! `curl` fallback for proxies, redirects, and TLS/transport edge cases.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Cap per-address connect attempts when multiple addresses are available so one
/// unreachable endpoint does not exhaust the entire connection budget.
const MULTI_ADDR_CONNECT_CAP: Duration = Duration::from_secs(1);

fn has_proxy_env(keys: &[&str]) -> bool {
    keys.iter()
        .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

/// Returns `true` if an HTTP or universal proxy environment variable is set and non-empty.
pub(crate) fn has_http_proxy() -> bool {
    has_proxy_env(&["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"])
}

/// Returns `true` if an HTTPS or universal proxy environment variable is set and non-empty.
pub(crate) fn has_https_proxy() -> bool {
    has_proxy_env(&["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"])
}

/// Minimum remaining wall-clock budget worth spawning `curl` for.
///
/// Also guarantees we never pass `--max-time 0` / `0.000`, which `curl` treats as
/// unlimited time.
const MIN_CURL_TIMEOUT: Duration = Duration::from_millis(100);

/// Formats remaining wall-clock budget as a decimal `--max-time` argument for `curl`
/// (supported since curl 7.32.0), clamped to `full_budget` and returning `None` once
/// less than [`MIN_CURL_TIMEOUT`] remains.
pub(crate) fn remaining_curl_max_time(
    remaining: Duration,
    full_budget: Duration,
) -> Option<String> {
    let clamped = remaining.min(full_budget);
    if clamped < MIN_CURL_TIMEOUT {
        return None;
    }
    Some(format!(
        "{}.{:03}",
        clamped.as_secs(),
        clamped.subsec_millis()
    ))
}

/// Runs a blocking resolver closure on a detached helper thread so a stalled `getaddrinfo`
/// cannot block the caller past `timeout`.
pub(crate) fn resolve_with_timeout<F>(timeout: Duration, resolver: F) -> Option<Vec<SocketAddr>>
where
    F: FnOnce() -> Option<Vec<SocketAddr>> + Send + 'static,
{
    if timeout.is_zero() {
        return None;
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = tx.send(resolver());
    });
    rx.recv_timeout(timeout).ok().flatten()
}

/// Resolves `(host, port)` querying IPv4 (`AF_INET`) first so dual-stack/container resolvers
/// do not pay parallel `A`+`AAAA` DNS conntrack races unless no IPv4 record exists.
pub(crate) fn resolve_host_ipv4_first(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    #[cfg(unix)]
    {
        if let Ok(c_host) = std::ffi::CString::new(host) {
            struct AddrInfoGuard(std::ptr::NonNull<libc::addrinfo>);
            impl Drop for AddrInfoGuard {
                fn drop(&mut self) {
                    // SAFETY: `self.0` was initialized as a non-null list head by a successful
                    // `libc::getaddrinfo` call and is freed once at scope exit.
                    unsafe { libc::freeaddrinfo(self.0.as_ptr()) };
                }
            }

            // SAFETY: `libc::addrinfo` is a C POD struct for which all-zero bytes is valid.
            let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
            hints.ai_family = libc::AF_INET;
            hints.ai_socktype = libc::SOCK_STREAM;

            let mut res: std::mem::MaybeUninit<*mut libc::addrinfo> =
                std::mem::MaybeUninit::uninit();
            // SAFETY: `c_host` is NUL-terminated, service is NULL (port assigned below),
            // `hints` is initialized, and `res` points to valid writable stack storage.
            let rc = unsafe {
                libc::getaddrinfo(c_host.as_ptr(), std::ptr::null(), &hints, res.as_mut_ptr())
            };
            let mut addrs = Vec::new();
            if rc == 0 {
                // SAFETY: `libc::getaddrinfo` returning `0` guarantees `res` was initialized.
                let head = unsafe { res.assume_init() };
                if let Some(nn_head) = std::ptr::NonNull::new(head) {
                    let guard = AddrInfoGuard(nn_head);
                    let mut cur = Some(guard.0);
                    while let Some(node) = cur {
                        // SAFETY: `node` walks non-null nodes in the list owned by `guard` until
                        // `drop(guard)` below; `read_unaligned` copies the C struct safely.
                        let info = unsafe { std::ptr::read_unaligned(node.as_ptr()) };
                        if !info.ai_addr.is_null()
                            && info.ai_family == libc::AF_INET
                            && (info.ai_addrlen as usize)
                                >= std::mem::size_of::<libc::sockaddr_in>()
                        {
                            // SAFETY: verified `ai_family == AF_INET`, non-null `ai_addr`, and
                            // `ai_addrlen >= size_of::<sockaddr_in>()`; unaligned read avoids
                            // assuming C allocator alignment guarantees.
                            let sin = unsafe {
                                std::ptr::read_unaligned(info.ai_addr.cast::<libc::sockaddr_in>())
                            };
                            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                            addrs.push(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)));
                        }
                        cur = std::ptr::NonNull::new(info.ai_next);
                    }
                    drop(guard);
                }
            }
            if !addrs.is_empty() {
                return Some(addrs);
            }
        }
        (host, port).to_socket_addrs().ok().map(Iterator::collect)
    }

    #[cfg(not(unix))]
    {
        let mut addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().ok()?.collect();
        addrs.sort_by_key(|a| u8::from(a.is_ipv6()));
        (!addrs.is_empty()).then_some(addrs)
    }
}

/// Sends a single plain HTTP/1.1 `GET` request to `host:80` over a direct `TcpStream`
/// with `TCP_NODELAY` enabled, bounded by `deadline`, avoiding `curl` fork+exec and TLS
/// handshake overhead. Returns `Some(body)` only on a complete HTTP 200 UTF-8 response;
/// returns `None` when a proxy is configured, status is non-200, or transport/framing fails.
pub(crate) fn http_get_plain(
    host: &str,
    path_and_query: &str,
    connect_budget: Duration,
    deadline: Instant,
) -> Option<String> {
    if has_http_proxy() {
        return None;
    }

    let now = Instant::now();
    let connect_deadline = deadline.min(now + connect_budget);
    let dns_budget = connect_deadline.saturating_duration_since(now);
    let host_owned = host.to_string();
    let addrs = resolve_with_timeout(dns_budget, move || resolve_host_ipv4_first(&host_owned, 80))?;
    if addrs.is_empty() {
        return None;
    }

    http_get_addrs(host, path_and_query, addrs, connect_deadline, deadline)
}

/// Connects to the first reachable address in `addrs` before `connect_deadline`, then sends and
/// parses one HTTP/1.1 `GET` request before `deadline`.
pub(crate) fn http_get_addrs(
    host: &str,
    path_and_query: &str,
    addrs: Vec<SocketAddr>,
    connect_deadline: Instant,
    deadline: Instant,
) -> Option<String> {
    let multi = addrs.len() > 1;
    let mut stream = None;
    for addr in addrs.into_iter().take(4) {
        let remaining = connect_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let timeout = if multi {
            remaining.min(MULTI_ADDR_CONNECT_CAP)
        } else {
            remaining
        };
        if let Ok(s) = TcpStream::connect_timeout(&addr, timeout) {
            stream = Some(s);
            break;
        }
    }
    let stream = stream?;

    read_http_response(stream, host, path_and_query, deadline)
}

/// Writes the HTTP/1.1 `GET` request on `stream` and reads until completion, clean EOF, or error.
///
/// Any transport error or deadline expiration while reading returns `None` unconditionally
/// so truncated unframed responses are never mistaken for complete bodies.
fn read_http_response(
    mut stream: TcpStream,
    host: &str,
    path_and_query: &str,
    deadline: Instant,
) -> Option<String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return None;
    }
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(remaining));

    let request = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;

    let mut raw = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > 64 * 1024 {
                    return None;
                }
                if is_http_response_complete(&raw) {
                    break;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }

    parse_http_response(&raw)
}

/// Finds the end of the HTTP header block and splits `(header_bytes, body_bytes)`.
fn split_http_headers(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| (&raw[..pos], &raw[pos + 4..]))
}

/// Returns `true` when headers have arrived and either `Content-Length` bytes or the
/// terminating chunk (`0\r\n\r\n`) is already present in `raw`.
fn is_http_response_complete(raw: &[u8]) -> bool {
    let Some((headers_raw, body)) = split_http_headers(raw) else {
        return false;
    };
    let Ok(headers_str) = std::str::from_utf8(headers_raw) else {
        return false;
    };
    let mut chunked = false;
    let mut content_len: Option<usize> = None;
    for line in headers_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }
    if chunked {
        decode_chunked_body(body).is_some()
    } else if let Some(len) = content_len {
        body.len() >= len
    } else {
        false
    }
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` payload, returning `None` if malformed
/// or incomplete.
fn decode_chunked_body(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&data[..line_end]).ok()?;
        let size_hex = size_str.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            // Require the final CRLF (or trailer section ending in CRLF) so partial
            // reads are not mistaken for complete chunked responses.
            if data.starts_with(b"\r\n") || data.windows(4).any(|w| w == b"\r\n\r\n") {
                return Some(out);
            }
            return None;
        }
        let end = size.checked_add(2)?;
        if data.len() < end {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        if &data[size..end] != b"\r\n" {
            return None;
        }
        data = &data[end..];
    }
}

/// Parses a raw HTTP response buffer, returning `Some(body)` only for a complete HTTP 200
/// UTF-8 payload.
fn parse_http_response(raw: &[u8]) -> Option<String> {
    let (headers_raw, body) = split_http_headers(raw)?;
    let headers_str = std::str::from_utf8(headers_raw).ok()?;
    let status_line = headers_str.lines().next()?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())?;

    if status_code != 200 {
        return None;
    }

    let mut chunked = false;
    let mut content_len: Option<usize> = None;
    for line in headers_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }

    let decoded = if chunked {
        decode_chunked_body(body)?
    } else if let Some(len) = content_len {
        if body.len() < len {
            return None;
        }
        body[..len].to_vec()
    } else {
        body.to_vec()
    };

    String::from_utf8(decoded).ok()
}

/// Runs `curl -sf --proto =http,https --max-time <max_time> <url>` and returns stdout
/// on success, `None` on failure.
///
/// Redirect following (`-L`) is intentionally disabled so an intercepted plain-HTTP
/// response or DNS hijack can never steer `curl` toward arbitrary internal endpoints.
pub(crate) fn curl_get(url: &str, max_time: &str) -> Option<String> {
    let out = std::process::Command::new("curl")
        .args(["-sf", "--proto", "=http,https", "--max-time", max_time, url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_host_ipv4_first_handles_loopback() {
        let addrs = resolve_host_ipv4_first("127.0.0.1", 80).expect("loopback resolve");
        assert!(addrs
            .iter()
            .any(|a| *a == SocketAddr::from(([127, 0, 0, 1], 80))));
    }

    #[test]
    fn parse_http_response_handles_plain_and_chunked_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 43\r\nConnection: close\r\n\r\nNewbury Park, California, US|\xe2\x98\x81\xef\xb8\x8f |+69\xc2\xb0F";
        assert_eq!(
            parse_http_response(plain).as_deref(),
            Some("Newbury Park, California, US|☁️ |+69°F")
        );

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nLondon\r\nF\r\n|\xe2\x98\x81\xef\xb8\x8f |+15\xc2\xb0C\r\n0\r\n\r\n";
        assert_eq!(
            parse_http_response(chunked).as_deref(),
            Some("London|☁️ |+15°C")
        );

        assert_eq!(
            parse_http_response(b"HTTP/1.1 500 Internal Server Error\r\n\r\nunknown location"),
            None
        );
        assert_eq!(
            parse_http_response(b"HTTP/1.1 302 Found\r\nLocation: https://wttr.in/\r\n\r\n"),
            None
        );
        assert_eq!(
            parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort"),
            None
        );
        assert!(is_http_response_complete(plain));
        assert!(is_http_response_complete(chunked));
        assert!(!is_http_response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nLondon\r\n"
        ));
    }

    #[test]
    fn decode_chunked_body_rejects_huge_chunk_sizes() {
        for huge in [usize::MAX, usize::MAX - 1, usize::MAX - 2] {
            let body = format!("{huge:X}\r\nx\r\n0\r\n\r\n");
            assert_eq!(decode_chunked_body(body.as_bytes()), None);
            let http = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
            assert_eq!(parse_http_response(http.as_bytes()), None);
        }
        assert_eq!(
            decode_chunked_body(b"FFFFFFFFFFFFFFFF\r\nx\r\n0\r\n\r\n"),
            None
        );
    }

    #[test]
    fn resolve_with_timeout_caps_stalled_dns() {
        use std::net::{IpAddr, Ipv4Addr};

        let start = Instant::now();
        let timed_out = resolve_with_timeout(Duration::from_millis(40), || {
            std::thread::sleep(Duration::from_millis(400));
            Some(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80)])
        });
        assert_eq!(timed_out, None);
        assert!(start.elapsed() < Duration::from_millis(250));

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
        let ok = resolve_with_timeout(Duration::from_secs(1), move || Some(vec![addr]));
        assert_eq!(ok, Some(vec![addr]));
        assert_eq!(
            resolve_with_timeout(Duration::ZERO, move || Some(vec![addr])),
            None
        );
    }

    #[test]
    fn remaining_curl_max_time_respects_budget() {
        let budget = Duration::from_secs(4);
        assert_eq!(
            remaining_curl_max_time(Duration::from_secs(4), budget).as_deref(),
            Some("4.000")
        );
        assert_eq!(
            remaining_curl_max_time(Duration::from_millis(3950), budget).as_deref(),
            Some("3.950")
        );
        assert_eq!(
            remaining_curl_max_time(Duration::from_millis(2500), budget).as_deref(),
            Some("2.500")
        );
        assert_eq!(
            remaining_curl_max_time(Duration::from_millis(1850), Duration::from_secs(2)).as_deref(),
            Some("1.850")
        );
        assert_eq!(
            remaining_curl_max_time(Duration::from_millis(500), Duration::from_secs(2)).as_deref(),
            Some("0.500")
        );
        assert_eq!(
            remaining_curl_max_time(Duration::from_millis(100), Duration::from_secs(2)).as_deref(),
            Some("0.100")
        );
        assert_eq!(
            remaining_curl_max_time(Duration::from_millis(99), Duration::from_secs(2)),
            None
        );
        assert_eq!(
            remaining_curl_max_time(Duration::ZERO, Duration::from_secs(2)),
            None
        );
        assert_eq!(
            remaining_curl_max_time(Duration::from_secs(5), Duration::from_secs(2)).as_deref(),
            Some("2.000")
        );
    }

    #[test]
    fn http_get_addrs_handles_unframed_eof_vs_read_timeout() {
        use std::net::{Shutdown, TcpListener};

        // Clean EOF on an unframed (no Content-Length / chunked) body succeeds.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut req = [0u8; 512];
            let _ = conn.read(&mut req);
            conn.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nLondon|\xe2\x98\x81\xef\xb8\x8f |+15\xc2\xb0C")
                .expect("write");
            let _ = conn.shutdown(Shutdown::Write);
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            http_get_addrs("127.0.0.1", "/?format=x", vec![addr], deadline, deadline).as_deref(),
            Some("London|☁️ |+15°C")
        );
        server.join().expect("server thread");

        // Stalled unframed body that hits read timeout must return None, never truncated Ok.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut req = [0u8; 512];
            let _ = conn.read(&mut req);
            conn.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nLondon|")
                .expect("write partial");
            let _ = done_rx.recv();
        });
        let deadline = Instant::now() + Duration::from_millis(80);
        assert_eq!(
            http_get_addrs("127.0.0.1", "/?format=x", vec![addr], deadline, deadline),
            None
        );
        let _ = done_tx.send(());
        server.join().expect("server thread");

        // Expired connect deadline returns None without attempting connections.
        let expired = Instant::now() - Duration::from_millis(1);
        assert_eq!(
            http_get_addrs(
                "127.0.0.1",
                "/?format=x",
                vec![addr],
                expired,
                Instant::now() + Duration::from_secs(1)
            ),
            None
        );
    }
}
