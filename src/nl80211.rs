// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Native Linux Wi-Fi link telemetry via unprivileged `nl80211` Generic Netlink.
//!
//! Queries the kernel directly (`NL80211_CMD_GET_INTERFACE`, `NL80211_CMD_GET_STATION`, and
//! cached `NL80211_CMD_GET_SCAN` solely when an older driver omits `SSID` from `GET_INTERFACE`)
//! with zero subprocess spawns and no active RF scans.

use crate::network::{dbm_to_signal_pct, freq_mhz_to_channel, WifiLinkData};

const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const NLA_HDRLEN: usize = 4;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_MULTI: u16 = 0x0002;
const NLM_F_DUMP_INTR: u16 = 0x0010;
#[cfg(target_os = "linux")]
const NLM_F_REQUEST: u16 = 0x0001;
#[cfg(target_os = "linux")]
const NLM_F_DUMP: u16 = 0x0300;

#[cfg(target_os = "linux")]
const NETLINK_GENERIC: i32 = 16;
#[cfg(target_os = "linux")]
const GENL_ID_CTRL: u16 = 0x10;
#[cfg(target_os = "linux")]
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
#[cfg(target_os = "linux")]
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

#[cfg(target_os = "linux")]
const NL80211_CMD_GET_INTERFACE: u8 = 5;
#[cfg(target_os = "linux")]
const NL80211_CMD_GET_STATION: u8 = 17;
#[cfg(target_os = "linux")]
const NL80211_CMD_GET_SCAN: u8 = 32;

pub(crate) const NL80211_IFTYPE_STATION: u32 = 2;

const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_STA_INFO: u16 = 21;
const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
const NL80211_ATTR_BSS: u16 = 47;
const NL80211_ATTR_SSID: u16 = 52;
const NL80211_ATTR_CHANNEL_WIDTH: u16 = 159;
const NL80211_ATTR_MLO_LINKS: u16 = 312;
const NL80211_ATTR_MLO_LINK_ID: u16 = 313;

const NL80211_STA_INFO_SIGNAL: u16 = 7;
const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
const NL80211_STA_INFO_TX_RETRIES: u16 = 11;
const NL80211_STA_INFO_TX_FAILED: u16 = 12;
const NL80211_STA_INFO_SIGNAL_AVG: u16 = 13;
const NL80211_STA_INFO_RX_BITRATE: u16 = 14;
const NL80211_STA_INFO_BEACON_LOSS: u16 = 18;
const NL80211_STA_INFO_EXPECTED_THROUGHPUT: u16 = 27;

const NL80211_RATE_INFO_BITRATE: u16 = 1;
const NL80211_RATE_INFO_MCS: u16 = 2;
const NL80211_RATE_INFO_40_MHZ_WIDTH: u16 = 3;
const NL80211_RATE_INFO_BITRATE32: u16 = 5;
const NL80211_RATE_INFO_VHT_MCS: u16 = 6;
const NL80211_RATE_INFO_80_MHZ_WIDTH: u16 = 8;
const NL80211_RATE_INFO_80P80_MHZ_WIDTH: u16 = 9;
const NL80211_RATE_INFO_160_MHZ_WIDTH: u16 = 10;
const NL80211_RATE_INFO_HE_MCS: u16 = 13;
const NL80211_RATE_INFO_320_MHZ_WIDTH: u16 = 18;
const NL80211_RATE_INFO_EHT_MCS: u16 = 19;

const NL80211_BSS_FREQUENCY: u16 = 2;
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
const NL80211_BSS_SIGNAL_MBM: u16 = 7;
const NL80211_BSS_STATUS: u16 = 9;
const NL80211_BSS_BEACON_IES: u16 = 11;
const NL80211_BSS_STATUS_ASSOCIATED: u32 = 1;

/// Status returned after parsing a single `recv()` buffer of Generic Netlink messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenlBatchStatus {
    Continue,
    Done,
    Error,
}

/// Parsed subset of `NL80211_CMD_GET_INTERFACE`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Nl80211IfaceInfo {
    pub iftype: Option<u32>,
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub channel_width_mhz: Option<u16>,
    pub mlo_links: Vec<(Option<u8>, Option<u32>, Option<u16>)>,
}

/// Parsed subset of a nested `NL80211_STA_INFO_{TX,RX}_BITRATE` attribute.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Nl80211RateInfo {
    pub bitrate_mbps: Option<f32>,
    pub width_mhz: Option<u16>,
    pub phy_standard: Option<&'static str>,
}

/// Parsed subset of `NL80211_CMD_GET_STATION`.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Nl80211StationInfo {
    pub signal_dbm: Option<i32>,
    pub tx_rate: Nl80211RateInfo,
    pub rx_rate: Nl80211RateInfo,
    pub expected_throughput_mbps: Option<f32>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    pub beacon_loss: Option<u32>,
}

/// Parsed subset of an associated BSS from cached `NL80211_CMD_GET_SCAN`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Nl80211BssInfo {
    pub ssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub signal_dbm: Option<i32>,
}

/// Iterates Netlink attributes (`nlattr`) inside `buf` with strict bounds checks.
fn iter_nlas(mut buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if buf.len() < NLA_HDRLEN {
            return None;
        }
        let nla_len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        let nla_type = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3FFF;
        if nla_len < NLA_HDRLEN || nla_len > buf.len() {
            buf = &[];
            return None;
        }
        let payload = &buf[NLA_HDRLEN..nla_len];
        let aligned = (nla_len.saturating_add(3)) & !3;
        if aligned == 0 || aligned >= buf.len() {
            buf = &[];
        } else {
            buf = &buf[aligned..];
        }
        Some((nla_type, payload))
    })
}

fn read_u16_ne(bytes: &[u8]) -> Option<u16> {
    let arr: [u8; 2] = bytes.get(..2)?.try_into().ok()?;
    Some(u16::from_ne_bytes(arr))
}

fn read_u32_ne(bytes: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(arr))
}

fn read_i32_ne(bytes: &[u8]) -> Option<i32> {
    let arr: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(i32::from_ne_bytes(arr))
}

fn chan_width_to_mhz(raw: u32) -> Option<u16> {
    match raw {
        0 | 1 => Some(20),
        2 => Some(40),
        3 => Some(80),
        4 | 5 => Some(160),
        6 => Some(5),
        7 => Some(10),
        13 => Some(320),
        _ => None,
    }
}

fn decode_ssid_bytes(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.iter().all(|&b| b == 0) {
        return None;
    }
    let trimmed = match raw.iter().position(|&b| b == 0) {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    let s = String::from_utf8_lossy(trimmed).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn parse_ie_ssid(ies: &[u8]) -> Option<String> {
    let mut off = 0usize;
    while off.saturating_add(2) <= ies.len() {
        let tag = ies[off];
        let len = ies[off + 1] as usize;
        let end = off.saturating_add(2).saturating_add(len);
        if end > ies.len() {
            break;
        }
        if tag == 0 {
            return decode_ssid_bytes(&ies[off + 2..end]);
        }
        off = end;
    }
    None
}

/// Parses one `recv()` chunk of Generic Netlink messages matching `req_seq`.
pub(crate) fn parse_genl_batch(
    buf: &[u8],
    req_seq: u32,
    out: &mut Vec<Vec<u8>>,
) -> GenlBatchStatus {
    let mut off = 0usize;
    while off.saturating_add(NLMSG_HDRLEN) <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > buf.len() - off {
            return GenlBatchStatus::Error;
        }
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let nlmsg_flags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
        let nlmsg_seq =
            u32::from_ne_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]);
        let msg_end = off + nlmsg_len;

        if nlmsg_seq == req_seq {
            if (nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
                return GenlBatchStatus::Error;
            }
            match nlmsg_type {
                NLMSG_ERROR => {
                    let Some(err) = read_i32_ne(&buf[off + NLMSG_HDRLEN..msg_end]) else {
                        return GenlBatchStatus::Error;
                    };
                    if err != 0 {
                        return GenlBatchStatus::Error;
                    }
                    if (nlmsg_flags & NLM_F_MULTI) == 0 {
                        return GenlBatchStatus::Done;
                    }
                }
                NLMSG_DONE => return GenlBatchStatus::Done,
                _ => {
                    if nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN {
                        out.push(buf[off + NLMSG_HDRLEN + GENL_HDRLEN..msg_end].to_vec());
                    }
                    if (nlmsg_flags & NLM_F_MULTI) == 0 {
                        return GenlBatchStatus::Done;
                    }
                }
            }
        }

        let aligned = (nlmsg_len.saturating_add(3)) & !3;
        if aligned == 0 || aligned >= buf.len() - off {
            break;
        }
        off += aligned;
    }
    GenlBatchStatus::Continue
}

/// Extracts `CTRL_ATTR_FAMILY_ID` from a `CTRL_CMD_GETFAMILY` reply payload.
pub(crate) fn parse_ctrl_family_id(genl_payload: &[u8]) -> Option<u16> {
    for (nla_type, payload) in iter_nlas(genl_payload) {
        if nla_type == CTRL_ATTR_FAMILY_ID {
            return read_u16_ne(payload);
        }
    }
    None
}

/// Parses an `NL80211_CMD_GET_INTERFACE` payload (including optional `NL80211_ATTR_MLO_LINKS`).
pub(crate) fn parse_iface_info(genl_payload: &[u8]) -> Option<Nl80211IfaceInfo> {
    let mut info = Nl80211IfaceInfo::default();
    let mut saw_any = false;
    for (nla_type, payload) in iter_nlas(genl_payload) {
        match nla_type {
            NL80211_ATTR_IFTYPE => {
                info.iftype = read_u32_ne(payload);
                saw_any = true;
            }
            NL80211_ATTR_SSID => {
                info.ssid = decode_ssid_bytes(payload);
                saw_any = true;
            }
            NL80211_ATTR_WIPHY_FREQ => {
                info.freq_mhz = read_u32_ne(payload).filter(|&f| f > 0);
                saw_any = true;
            }
            NL80211_ATTR_CHANNEL_WIDTH => {
                info.channel_width_mhz = read_u32_ne(payload).and_then(chan_width_to_mhz);
                saw_any = true;
            }
            NL80211_ATTR_MLO_LINKS => {
                for (_, link_payload) in iter_nlas(payload) {
                    let mut link_id = None;
                    let mut link_freq = None;
                    let mut link_width = None;
                    for (lt, lp) in iter_nlas(link_payload) {
                        match lt {
                            NL80211_ATTR_MLO_LINK_ID => link_id = lp.first().copied(),
                            NL80211_ATTR_WIPHY_FREQ => {
                                link_freq = read_u32_ne(lp).filter(|&f| f > 0);
                            }
                            NL80211_ATTR_CHANNEL_WIDTH => {
                                link_width = read_u32_ne(lp).and_then(chan_width_to_mhz);
                            }
                            _ => {}
                        }
                    }
                    if link_id.is_some() || link_freq.is_some() || link_width.is_some() {
                        info.mlo_links.push((link_id, link_freq, link_width));
                    }
                }
                saw_any = true;
            }
            _ => {}
        }
    }
    saw_any.then_some(info)
}

/// Parses a nested `NL80211_STA_INFO_{TX,RX}_BITRATE` attribute payload.
pub(crate) fn parse_rate_info(nla_payload: &[u8]) -> Nl80211RateInfo {
    let mut bitrate16: Option<u32> = None;
    let mut bitrate32: Option<u32> = None;
    let mut width_mhz: Option<u16> = None;
    let mut has_eht = false;
    let mut has_he = false;
    let mut has_vht = false;
    let mut has_ht = false;

    for (nla_type, payload) in iter_nlas(nla_payload) {
        match nla_type {
            NL80211_RATE_INFO_BITRATE => bitrate16 = read_u16_ne(payload).map(u32::from),
            NL80211_RATE_INFO_BITRATE32 => bitrate32 = read_u32_ne(payload),
            NL80211_RATE_INFO_40_MHZ_WIDTH => width_mhz = Some(width_mhz.unwrap_or(0).max(40)),
            NL80211_RATE_INFO_80_MHZ_WIDTH => width_mhz = Some(width_mhz.unwrap_or(0).max(80)),
            NL80211_RATE_INFO_80P80_MHZ_WIDTH | NL80211_RATE_INFO_160_MHZ_WIDTH => {
                width_mhz = Some(width_mhz.unwrap_or(0).max(160));
            }
            NL80211_RATE_INFO_320_MHZ_WIDTH => width_mhz = Some(320),
            NL80211_RATE_INFO_EHT_MCS => has_eht = true,
            NL80211_RATE_INFO_HE_MCS => has_he = true,
            NL80211_RATE_INFO_VHT_MCS => has_vht = true,
            NL80211_RATE_INFO_MCS => has_ht = true,
            _ => {}
        }
    }

    let raw_100kbps = bitrate32
        .filter(|&v| v > 0)
        .or_else(|| bitrate16.filter(|&v| v > 0));
    let phy_standard = if has_eht {
        Some("802.11be")
    } else if has_he {
        Some("802.11ax")
    } else if has_vht {
        Some("802.11ac")
    } else if has_ht {
        Some("802.11n")
    } else {
        None
    };

    Nl80211RateInfo {
        bitrate_mbps: raw_100kbps.map(|v| v as f32 / 10.0),
        width_mhz: width_mhz.filter(|&w| w > 0),
        phy_standard,
    }
}

/// Parses an `NL80211_CMD_GET_STATION` payload into [`Nl80211StationInfo`].
pub(crate) fn parse_station_info(genl_payload: &[u8]) -> Option<Nl80211StationInfo> {
    let sta_payload = iter_nlas(genl_payload)
        .find(|(t, _)| *t == NL80211_ATTR_STA_INFO)
        .map(|(_, p)| p)?;
    let mut info = Nl80211StationInfo::default();
    let mut sig: Option<i32> = None;
    let mut sig_avg: Option<i32> = None;

    for (nla_type, payload) in iter_nlas(sta_payload) {
        match nla_type {
            NL80211_STA_INFO_SIGNAL => {
                if let Some(&b) = payload.first() {
                    let dbm = i32::from(b as i8);
                    if dbm != 0 {
                        sig = Some(dbm);
                    }
                }
            }
            NL80211_STA_INFO_SIGNAL_AVG => {
                if let Some(&b) = payload.first() {
                    let dbm = i32::from(b as i8);
                    if dbm != 0 {
                        sig_avg = Some(dbm);
                    }
                }
            }
            NL80211_STA_INFO_TX_BITRATE => info.tx_rate = parse_rate_info(payload),
            NL80211_STA_INFO_RX_BITRATE => info.rx_rate = parse_rate_info(payload),
            NL80211_STA_INFO_EXPECTED_THROUGHPUT => {
                info.expected_throughput_mbps = read_u32_ne(payload)
                    .filter(|&kbps| kbps > 0)
                    .map(|kbps| kbps as f32 / 1000.0);
            }
            NL80211_STA_INFO_TX_RETRIES => info.tx_retries = read_u32_ne(payload),
            NL80211_STA_INFO_TX_FAILED => info.tx_failed = read_u32_ne(payload),
            NL80211_STA_INFO_BEACON_LOSS => info.beacon_loss = read_u32_ne(payload),
            _ => {}
        }
    }

    info.signal_dbm = sig.or(sig_avg);
    Some(info)
}

/// Extracts the associated BSS (when `NL80211_BSS_STATUS == ASSOCIATED`) from a cached
/// `NL80211_CMD_GET_SCAN` reply payload.
pub(crate) fn parse_scan_associated_bss(genl_payload: &[u8]) -> Option<Nl80211BssInfo> {
    let bss_payload = iter_nlas(genl_payload)
        .find(|(t, _)| *t == NL80211_ATTR_BSS)
        .map(|(_, p)| p)?;
    let mut is_associated = false;
    let mut freq_mhz = None;
    let mut signal_dbm = None;
    let mut probe_ies: Option<&[u8]> = None;
    let mut beacon_ies: Option<&[u8]> = None;

    for (nla_type, payload) in iter_nlas(bss_payload) {
        match nla_type {
            NL80211_BSS_STATUS => {
                is_associated = read_u32_ne(payload) == Some(NL80211_BSS_STATUS_ASSOCIATED);
            }
            NL80211_BSS_FREQUENCY => freq_mhz = read_u32_ne(payload).filter(|&f| f > 0),
            NL80211_BSS_SIGNAL_MBM => {
                signal_dbm = read_i32_ne(payload)
                    .filter(|&mbm| mbm != 0)
                    .map(|mbm| mbm / 100);
            }
            NL80211_BSS_INFORMATION_ELEMENTS => probe_ies = Some(payload),
            NL80211_BSS_BEACON_IES => beacon_ies = Some(payload),
            _ => {}
        }
    }

    if !is_associated {
        return None;
    }
    let ssid = probe_ies
        .and_then(parse_ie_ssid)
        .or_else(|| beacon_ies.and_then(parse_ie_ssid));
    Some(Nl80211BssInfo {
        ssid,
        freq_mhz,
        signal_dbm,
    })
}

/// Combines interface, station, and optional associated BSS records into a [`WifiLinkData`].
pub(crate) fn combine_wifi_link(
    iface: &Nl80211IfaceInfo,
    sta: Option<&Nl80211StationInfo>,
    bss: Option<&Nl80211BssInfo>,
) -> Option<WifiLinkData> {
    if let Some(iftype) = iface.iftype {
        if iftype != NL80211_IFTYPE_STATION {
            return None;
        }
    }
    if sta.is_none() && iface.ssid.is_none() && bss.is_none() {
        return None;
    }

    let first_mlo_freq = iface.mlo_links.iter().find_map(|(_, f, _)| *f);
    let first_mlo_width = iface.mlo_links.iter().find_map(|(_, _, w)| *w);
    let freq_mhz = iface
        .freq_mhz
        .or(first_mlo_freq)
        .or_else(|| bss.and_then(|b| b.freq_mhz));
    let channel = freq_mhz.and_then(freq_mhz_to_channel);
    let channel_width_mhz = iface
        .channel_width_mhz
        .or_else(|| sta.and_then(|s| s.tx_rate.width_mhz))
        .or_else(|| sta.and_then(|s| s.rx_rate.width_mhz))
        .or(first_mlo_width);
    let phy_standard = sta
        .and_then(|s| s.tx_rate.phy_standard)
        .or_else(|| sta.and_then(|s| s.rx_rate.phy_standard))
        .map(str::to_string);
    let signal_dbm = sta
        .and_then(|s| s.signal_dbm)
        .or_else(|| bss.and_then(|b| b.signal_dbm));
    let signal_pct = signal_dbm.map(|dbm| dbm_to_signal_pct(dbm) as u8);

    Some(WifiLinkData {
        ssid: iface
            .ssid
            .clone()
            .or_else(|| bss.and_then(|b| b.ssid.clone())),
        signal_dbm,
        signal_pct,
        rx_bitrate_mbps: sta.and_then(|s| s.rx_rate.bitrate_mbps),
        tx_bitrate_mbps: sta.and_then(|s| s.tx_rate.bitrate_mbps),
        freq_mhz,
        channel,
        channel_width_mhz,
        phy_standard,
        expected_throughput_mbps: sta.and_then(|s| s.expected_throughput_mbps),
        tx_retries: sta.and_then(|s| s.tx_retries),
        tx_failed: sta.and_then(|s| s.tx_failed),
        beacon_loss: sta.and_then(|s| s.beacon_loss),
    })
}

#[cfg(target_os = "linux")]
fn push_nla(out: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let nla_len = (NLA_HDRLEN + payload.len()) as u16;
    out.extend_from_slice(&nla_len.to_ne_bytes());
    out.extend_from_slice(&nla_type.to_ne_bytes());
    out.extend_from_slice(payload);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// Persistent unprivileged Linux `nl80211` Generic Netlink client.
#[cfg(target_os = "linux")]
pub(crate) struct Nl80211Client {
    fd: std::os::fd::OwnedFd,
    family_id: u16,
    seq: u32,
    recv_buf: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl Nl80211Client {
    /// Opens a `NETLINK_GENERIC` socket and resolves the `"nl80211"` family ID.
    pub(crate) fn open() -> Option<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        // SAFETY: Opens a fresh unprivileged Generic Netlink socket with `SOCK_CLOEXEC`.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_GENERIC,
            )
        };
        if raw_fd < 0 {
            return None;
        }
        // SAFETY: `raw_fd >= 0` is uniquely owned and closed automatically on drop.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: `libc::sockaddr_nl` is a plain C struct where zeroing initializes valid fields.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `fd` is open and `addr` is a valid stack `sockaddr_nl`.
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } != 0
        {
            return None;
        }

        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 500_000,
        };
        // SAFETY: `timeout` is a valid `libc::timeval` passed with its exact size.
        let _ = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };

        let mut client = Self {
            fd,
            family_id: 0,
            seq: 0,
            recv_buf: vec![0u8; 32 * 1024],
        };
        let mut attrs = Vec::with_capacity(16);
        push_nla(&mut attrs, CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
        let replies = client.exchange(GENL_ID_CTRL, NLM_F_REQUEST, CTRL_CMD_GETFAMILY, &attrs)?;
        let family_id = replies.iter().find_map(|m| parse_ctrl_family_id(m))?;
        client.family_id = family_id;
        Some(client)
    }

    fn exchange(
        &mut self,
        msg_type: u16,
        flags: u16,
        cmd: u8,
        attrs: &[u8],
    ) -> Option<Vec<Vec<u8>>> {
        use std::os::fd::AsRawFd;

        self.seq = self.seq.wrapping_add(1).max(1);
        let req_seq = self.seq;
        let total_len = (NLMSG_HDRLEN + GENL_HDRLEN + attrs.len()) as u32;
        let mut req = Vec::with_capacity(total_len as usize);
        req.extend_from_slice(&total_len.to_ne_bytes());
        req.extend_from_slice(&msg_type.to_ne_bytes());
        req.extend_from_slice(&flags.to_ne_bytes());
        req.extend_from_slice(&req_seq.to_ne_bytes());
        req.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = kernel/auto
        req.extend_from_slice(&[cmd, 1, 0, 0]); // genlmsghdr { cmd, version=1, reserved=0 }
        req.extend_from_slice(attrs);

        // SAFETY: `req` is a valid contiguous buffer and `self.fd` is an open netlink socket.
        let sent = unsafe { libc::send(self.fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) };
        if sent != req.len() as isize {
            return None;
        }

        let mut replies = Vec::new();
        for _ in 0..64 {
            // SAFETY: `self.recv_buf` is a writable 32 KiB buffer and `self.fd` is open.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    self.recv_buf.as_mut_ptr().cast(),
                    self.recv_buf.len(),
                    0,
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
            match parse_genl_batch(&self.recv_buf[..n as usize], req_seq, &mut replies) {
                GenlBatchStatus::Continue => {}
                GenlBatchStatus::Done => return Some(replies),
                GenlBatchStatus::Error => return None,
            }
        }
        None
    }

    /// Queries the connected station link telemetry for wireless interface `ifindex`.
    pub(crate) fn query_interface(&mut self, ifindex: u32) -> Option<WifiLinkData> {
        let mut attrs = Vec::with_capacity(8);
        push_nla(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());

        let iface_msgs = self.exchange(
            self.family_id,
            NLM_F_REQUEST,
            NL80211_CMD_GET_INTERFACE,
            &attrs,
        )?;
        let iface = iface_msgs.iter().find_map(|m| parse_iface_info(m))?;
        if iface.iftype != Some(NL80211_IFTYPE_STATION) {
            return None;
        }

        let sta_msgs = self
            .exchange(
                self.family_id,
                NLM_F_REQUEST | NLM_F_DUMP,
                NL80211_CMD_GET_STATION,
                &attrs,
            )
            .unwrap_or_default();
        let sta = sta_msgs.iter().find_map(|m| parse_station_info(m));

        // Only query the kernel's cached scan table (no RF scan) when an older driver omits SSID.
        let bss = if iface.ssid.is_none() && sta.is_some() {
            self.exchange(
                self.family_id,
                NLM_F_REQUEST | NLM_F_DUMP,
                NL80211_CMD_GET_SCAN,
                &attrs,
            )
            .and_then(|msgs| msgs.iter().find_map(|m| parse_scan_associated_bss(m)))
        } else {
            None
        };

        combine_wifi_link(&iface, sta.as_ref(), bss.as_ref())
    }
}

/// One-shot convenience query resolving `/sys/class/net/<iface>/ifindex` and querying `nl80211`.
#[cfg(target_os = "linux")]
pub(crate) fn query_interface_by_name(iface: &str) -> Option<WifiLinkData> {
    let ifindex = std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&i| i > 0)?;
    let mut client = Nl80211Client::open()?;
    client.query_interface(ifindex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nla(nla_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = (NLA_HDRLEN + payload.len()) as u16;
        let mut out = Vec::with_capacity((len as usize + 3) & !3);
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&nla_type.to_ne_bytes());
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn genl_msg(msg_type: u16, flags: u16, seq: u32, cmd: u8, attrs: &[u8]) -> Vec<u8> {
        let total = (NLMSG_HDRLEN + GENL_HDRLEN + attrs.len()) as u32;
        let mut out = Vec::with_capacity((total as usize + 3) & !3);
        out.extend_from_slice(&total.to_ne_bytes());
        out.extend_from_slice(&msg_type.to_ne_bytes());
        out.extend_from_slice(&flags.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&[cmd, 1, 0, 0]);
        out.extend_from_slice(attrs);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn parses_captured_wifi6_iface_and_station_payloads() {
        let mut iface_attrs = Vec::new();
        iface_attrs.extend(nla(NL80211_ATTR_IFINDEX, &2u32.to_ne_bytes()));
        iface_attrs.extend(nla(
            NL80211_ATTR_IFTYPE,
            &NL80211_IFTYPE_STATION.to_ne_bytes(),
        ));
        iface_attrs.extend(nla(NL80211_ATTR_WIPHY_FREQ, &5745u32.to_ne_bytes()));
        iface_attrs.extend(nla(NL80211_ATTR_CHANNEL_WIDTH, &5u32.to_ne_bytes())); // 160 MHz
        iface_attrs.extend(nla(NL80211_ATTR_SSID, b"TestWiFi"));
        let iface = parse_iface_info(&iface_attrs).expect("iface info");

        let mut tx_rate = Vec::new();
        tx_rate.extend(nla(NL80211_RATE_INFO_BITRATE32, &19215u32.to_ne_bytes()));
        tx_rate.extend(nla(NL80211_RATE_INFO_BITRATE, &19215u16.to_ne_bytes()));
        tx_rate.extend(nla(NL80211_RATE_INFO_160_MHZ_WIDTH, &[]));
        tx_rate.extend(nla(NL80211_RATE_INFO_HE_MCS, &[9]));

        let mut rx_rate = Vec::new();
        rx_rate.extend(nla(NL80211_RATE_INFO_BITRATE32, &21613u32.to_ne_bytes()));
        rx_rate.extend(nla(NL80211_RATE_INFO_160_MHZ_WIDTH, &[]));
        rx_rate.extend(nla(NL80211_RATE_INFO_HE_MCS, &[10]));

        let mut sta_inner = Vec::new();
        sta_inner.extend(nla(NL80211_STA_INFO_SIGNAL, &[(-48i8) as u8]));
        sta_inner.extend(nla(NL80211_STA_INFO_SIGNAL_AVG, &[(-49i8) as u8]));
        sta_inner.extend(nla(NL80211_STA_INFO_TX_BITRATE, &tx_rate));
        sta_inner.extend(nla(NL80211_STA_INFO_RX_BITRATE, &rx_rate));
        sta_inner.extend(nla(
            NL80211_STA_INFO_EXPECTED_THROUGHPUT,
            &1_481_476u32.to_ne_bytes(),
        ));
        sta_inner.extend(nla(NL80211_STA_INFO_TX_RETRIES, &13234u32.to_ne_bytes()));
        sta_inner.extend(nla(NL80211_STA_INFO_TX_FAILED, &2u32.to_ne_bytes()));
        sta_inner.extend(nla(NL80211_STA_INFO_BEACON_LOSS, &1u32.to_ne_bytes()));
        let sta_attrs = nla(NL80211_ATTR_STA_INFO, &sta_inner);
        let sta = parse_station_info(&sta_attrs).expect("station info");

        let link = combine_wifi_link(&iface, Some(&sta), None).expect("combined link");
        assert_eq!(link.ssid.as_deref(), Some("TestWiFi"));
        assert_eq!(link.signal_dbm, Some(-48));
        assert_eq!(link.signal_pct, Some(100));
        assert_eq!(link.rx_bitrate_mbps, Some(2161.3));
        assert_eq!(link.tx_bitrate_mbps, Some(1921.5));
        assert_eq!(link.freq_mhz, Some(5745));
        assert_eq!(link.channel, Some(149));
        assert_eq!(link.channel_width_mhz, Some(160));
        assert_eq!(link.phy_standard.as_deref(), Some("802.11ax"));
        assert_eq!(link.expected_throughput_mbps, Some(1481.476));
        assert_eq!(link.tx_retries, Some(13234));
        assert_eq!(link.tx_failed, Some(2));
        assert_eq!(link.beacon_loss, Some(1));
    }

    #[test]
    fn parses_legacy_bitrate16_vht_eht_and_mlo_links() {
        // Legacy 16-bit bitrate with VHT MCS and 80 MHz width.
        let mut vht = Vec::new();
        vht.extend(nla(NL80211_RATE_INFO_BITRATE, &8667u16.to_ne_bytes()));
        vht.extend(nla(NL80211_RATE_INFO_80_MHZ_WIDTH, &[]));
        vht.extend(nla(NL80211_RATE_INFO_VHT_MCS, &[9]));
        let parsed_vht = parse_rate_info(&vht);
        assert_eq!(parsed_vht.bitrate_mbps, Some(866.7));
        assert_eq!(parsed_vht.width_mhz, Some(80));
        assert_eq!(parsed_vht.phy_standard, Some("802.11ac"));

        // Wi-Fi 7 EHT 320 MHz with MLO links fallback on interface.
        let mut eht = Vec::new();
        eht.extend(nla(NL80211_RATE_INFO_BITRATE32, &57648u32.to_ne_bytes()));
        eht.extend(nla(NL80211_RATE_INFO_320_MHZ_WIDTH, &[]));
        eht.extend(nla(NL80211_RATE_INFO_EHT_MCS, &[13]));
        let parsed_eht = parse_rate_info(&eht);
        assert_eq!(parsed_eht.bitrate_mbps, Some(5764.8));
        assert_eq!(parsed_eht.width_mhz, Some(320));
        assert_eq!(parsed_eht.phy_standard, Some("802.11be"));

        let mut link0 = Vec::new();
        link0.extend(nla(NL80211_ATTR_MLO_LINK_ID, &[0]));
        link0.extend(nla(NL80211_ATTR_WIPHY_FREQ, &6135u32.to_ne_bytes()));
        link0.extend(nla(NL80211_ATTR_CHANNEL_WIDTH, &13u32.to_ne_bytes())); // 320 MHz
        let mlo_nested = nla(0, &link0);

        let mut iface_attrs = Vec::new();
        iface_attrs.extend(nla(
            NL80211_ATTR_IFTYPE,
            &NL80211_IFTYPE_STATION.to_ne_bytes(),
        ));
        iface_attrs.extend(nla(NL80211_ATTR_MLO_LINKS, &mlo_nested));
        let iface = parse_iface_info(&iface_attrs).expect("mlo iface");
        assert_eq!(iface.mlo_links, vec![(Some(0), Some(6135), Some(320))]);

        let sta = Nl80211StationInfo {
            signal_dbm: Some(-55),
            tx_rate: parsed_eht,
            ..Default::default()
        };
        let combined = combine_wifi_link(&iface, Some(&sta), None).expect("mlo combined");
        assert_eq!(combined.freq_mhz, Some(6135));
        assert_eq!(combined.channel, Some(37));
        assert_eq!(combined.channel_width_mhz, Some(320));
        assert_eq!(combined.phy_standard.as_deref(), Some("802.11be"));
        assert_eq!(combined.signal_pct, Some(90));
    }

    #[test]
    fn parses_scan_associated_bss_and_skips_unassociated_or_hidden() {
        // Non-associated BSS must be skipped.
        let mut other = Vec::new();
        other.extend(nla(NL80211_BSS_STATUS, &0u32.to_ne_bytes()));
        other.extend(nla(NL80211_BSS_FREQUENCY, &2412u32.to_ne_bytes()));
        assert_eq!(
            parse_scan_associated_bss(&nla(NL80211_ATTR_BSS, &other)),
            None
        );

        // Associated BSS with probe IE SSID tag 0.
        let mut ies = vec![1, 2, 0x82, 0x84, 0, 8];
        ies.extend_from_slice(b"Fallback");
        let mut assoc = Vec::new();
        assoc.extend(nla(
            NL80211_BSS_STATUS,
            &NL80211_BSS_STATUS_ASSOCIATED.to_ne_bytes(),
        ));
        assoc.extend(nla(NL80211_BSS_FREQUENCY, &5180u32.to_ne_bytes()));
        assoc.extend(nla(NL80211_BSS_SIGNAL_MBM, &(-6200i32).to_ne_bytes()));
        assoc.extend(nla(NL80211_BSS_INFORMATION_ELEMENTS, &ies));
        let bss = parse_scan_associated_bss(&nla(NL80211_ATTR_BSS, &assoc)).expect("assoc bss");
        assert_eq!(bss.ssid.as_deref(), Some("Fallback"));
        assert_eq!(bss.freq_mhz, Some(5180));
        assert_eq!(bss.signal_dbm, Some(-62));

        // Hidden all-zero SSID decodes to None.
        let hidden_ies = vec![0, 4, 0, 0, 0, 0];
        assert_eq!(parse_ie_ssid(&hidden_ies), None);
        assert_eq!(decode_ssid_bytes(b"\0\0\0"), None);
    }

    #[test]
    fn genl_batch_handles_family_id_errors_intr_and_truncation() {
        let fam_attrs = nla(CTRL_ATTR_FAMILY_ID, &42u16.to_ne_bytes());
        let fam_msg = genl_msg(GENL_ID_CTRL_TEST, 0, 1, 1, &fam_attrs);
        let mut replies = Vec::new();
        assert_eq!(
            parse_genl_batch(&fam_msg, 1, &mut replies),
            GenlBatchStatus::Done
        );
        assert_eq!(replies.len(), 1);
        assert_eq!(parse_ctrl_family_id(&replies[0]), Some(42));

        // Interrupted dump must error.
        let intr = genl_msg(42, NLM_F_MULTI | NLM_F_DUMP_INTR, 2, 17, &[]);
        assert_eq!(
            parse_genl_batch(&intr, 2, &mut Vec::new()),
            GenlBatchStatus::Error
        );

        // Non-zero NLMSG_ERROR must error.
        let mut err_msg = Vec::new();
        err_msg.extend_from_slice(&20u32.to_ne_bytes());
        err_msg.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        err_msg.extend_from_slice(&0u16.to_ne_bytes());
        err_msg.extend_from_slice(&3u32.to_ne_bytes());
        err_msg.extend_from_slice(&0u32.to_ne_bytes());
        err_msg.extend_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(
            parse_genl_batch(&err_msg, 3, &mut Vec::new()),
            GenlBatchStatus::Error
        );

        // Multi-part followed by NLMSG_DONE finishes cleanly.
        let mut multi = genl_msg(42, NLM_F_MULTI, 4, 17, &fam_attrs);
        multi.extend_from_slice(&16u32.to_ne_bytes());
        multi.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        multi.extend_from_slice(&NLM_F_MULTI.to_ne_bytes());
        multi.extend_from_slice(&4u32.to_ne_bytes());
        multi.extend_from_slice(&0u32.to_ne_bytes());
        let mut multi_replies = Vec::new();
        assert_eq!(
            parse_genl_batch(&multi, 4, &mut multi_replies),
            GenlBatchStatus::Done
        );
        assert_eq!(multi_replies.len(), 1);

        // Truncated message errors cleanly.
        assert_eq!(
            parse_genl_batch(&fam_msg[..18], 1, &mut Vec::new()),
            GenlBatchStatus::Error
        );

        // Disconnected station returns None.
        let iface = Nl80211IfaceInfo {
            iftype: Some(NL80211_IFTYPE_STATION),
            ..Default::default()
        };
        assert_eq!(combine_wifi_link(&iface, None, None), None);
        // AP mode interface returns None.
        let ap = Nl80211IfaceInfo {
            iftype: Some(3),
            ssid: Some("MyAP".to_string()),
            ..Default::default()
        };
        assert_eq!(combine_wifi_link(&ap, None, None), None);
    }

    const GENL_ID_CTRL_TEST: u16 = 0x10;
}
