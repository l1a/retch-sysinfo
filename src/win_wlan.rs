// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Native Windows Wireless LAN telemetry via dynamically loaded `wlanapi.dll`.
//!
//! Loads `wlanapi.dll` from `System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) so hosts without the
//! Wireless LAN Service (such as headless servers) degrade cleanly without a hard DLL import,
//! and replaces the slow `netsh wlan show interfaces` subprocess in `detect_wifi()`.

use crate::network::WifiLinkData;

#[cfg(any(target_os = "windows", test))]
const WLAN_MAX_NAME_LENGTH: usize = 256;
#[cfg(any(target_os = "windows", test))]
const DOT11_SSID_MAX_LENGTH: usize = 32;

#[cfg(target_os = "windows")]
const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;
#[cfg(target_os = "windows")]
const WLAN_INTF_OPCODE_CURRENT_CONNECTION: u32 = 7;
#[cfg(target_os = "windows")]
const WLAN_INTF_OPCODE_CHANNEL_NUMBER: u32 = 8;
#[cfg(target_os = "windows")]
const WLAN_INTF_OPCODE_RSSI: u32 = 0x1000_0102;
#[cfg(target_os = "windows")]
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

/// Win32 `GUID` (`guiddef.h`).
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[cfg(any(target_os = "windows", test))]
impl Guid {
    /// Returns the raw in-memory 16-byte layout matching `MIB_IF_ROW2.interface_guid`.
    pub(crate) fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.data1.to_le_bytes());
        out[4..6].copy_from_slice(&self.data2.to_le_bytes());
        out[6..8].copy_from_slice(&self.data3.to_le_bytes());
        out[8..16].copy_from_slice(&self.data4);
        out
    }
}

/// Win32 `WLAN_INTERFACE_INFO` (`wlanapi.h`).
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct WlanInterfaceInfo {
    interface_guid: Guid,
    str_interface_description: [u16; WLAN_MAX_NAME_LENGTH],
    is_state: u32,
}

/// Win32 `WLAN_INTERFACE_INFO_LIST` (`wlanapi.h`).
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
struct WlanInterfaceInfoList {
    dw_number_of_items: u32,
    dw_index: u32,
    interface_info: [WlanInterfaceInfo; 1],
}

/// Win32 `DOT11_SSID` (`wlantypes.h`).
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Dot11Ssid {
    u_ssid_length: u32,
    uc_ssid: [u8; DOT11_SSID_MAX_LENGTH],
}

/// Win32 `WLAN_ASSOCIATION_ATTRIBUTES` (`wlanapi.h`).
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct WlanAssociationAttributes {
    dot11_ssid: Dot11Ssid,
    dot11_bss_type: u32,
    dot11_bssid: [u8; 6],
    dot11_phy_type: u32,
    u_dot11_phy_index: u32,
    wlan_signal_quality: u32,
    ul_rx_rate: u32,
    ul_tx_rate: u32,
}

/// Win32 `WLAN_SECURITY_ATTRIBUTES` (`wlanapi.h`).
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct WlanSecurityAttributes {
    b_security_enabled: i32,
    b_onex_enabled: i32,
    dot11_auth_algorithm: u32,
    dot11_cipher_algorithm: u32,
}

/// Win32 `WLAN_CONNECTION_ATTRIBUTES` (`wlanapi.h`).
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct WlanConnectionAttributes {
    is_state: u32,
    wlan_connection_mode: u32,
    str_profile_name: [u16; WLAN_MAX_NAME_LENGTH],
    wlan_association_attributes: WlanAssociationAttributes,
    wlan_security_attributes: WlanSecurityAttributes,
}

/// Maps a Windows `DOT11_PHY_TYPE` enum value to its short 802.11 generation label.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn dot11_phy_type_label(phy: u32) -> Option<&'static str> {
    match phy {
        4 => Some("802.11a"),
        5 => Some("802.11b"),
        6 => Some("802.11g"),
        7 => Some("802.11n"),
        8 => Some("802.11ac"),
        9 => Some("802.11ad"),
        10 => Some("802.11ax"),
        11 => Some("802.11be"),
        _ => None,
    }
}

/// Decodes a non-NUL-terminated `DOT11_SSID` byte array clamped to `DOT11_SSID_MAX_LENGTH`.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn decode_dot11_ssid(len: u32, bytes: &[u8; DOT11_SSID_MAX_LENGTH]) -> Option<String> {
    let clamped = (len as usize).min(DOT11_SSID_MAX_LENGTH);
    if clamped == 0 {
        return None;
    }
    let slice = &bytes[..clamped];
    if slice.iter().all(|&b| b == 0) {
        return None;
    }
    let trimmed = match slice.iter().position(|&b| b == 0) {
        Some(pos) => &slice[..pos],
        None => slice,
    };
    let s = String::from_utf8_lossy(trimmed).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Builds a [`WifiLinkData`] from Windows Native Wifi query values.
///
/// Leaves `freq_mhz` as `None` for HE/EHT (`phy_type >= 10`) because 6 GHz channel numbers
/// overlap 2.4/5 GHz numbers and `wlan_intf_opcode_channel_number` does not report band.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn build_windows_wifi_link(
    ssid: Option<String>,
    phy_type: u32,
    signal_quality: u32,
    rx_kbps: u32,
    tx_kbps: u32,
    channel: Option<u32>,
    rssi_dbm: Option<i32>,
) -> WifiLinkData {
    let rx_bitrate_mbps = (rx_kbps > 0).then_some(rx_kbps as f32 / 1000.0);
    let tx_bitrate_mbps = (tx_kbps > 0).then_some(tx_kbps as f32 / 1000.0);
    let signal_pct = Some(signal_quality.min(100) as u8);
    let signal_dbm = rssi_dbm.filter(|&r| (-100..0).contains(&r));
    let channel = channel.filter(|&c| c > 0);
    let freq_mhz = if phy_type < 10 {
        channel.and_then(|c| match c {
            1..=13 => Some(2407 + 5 * c),
            14 => Some(2484),
            32..=177 => Some(5000 + 5 * c),
            _ => None,
        })
    } else {
        None
    };

    WifiLinkData {
        ssid,
        signal_dbm,
        signal_pct,
        rx_bitrate_mbps,
        tx_bitrate_mbps,
        freq_mhz,
        channel,
        channel_width_mhz: None,
        phy_standard: dot11_phy_type_label(phy_type).map(str::to_string),
        expected_throughput_mbps: None,
        tx_retries: None,
        tx_failed: None,
        beacon_loss: None,
    }
}

#[cfg(target_os = "windows")]
mod win_api {
    use super::*;
    use std::ffi::{c_char, c_void};
    use std::mem::size_of;
    use std::ptr;
    use std::sync::OnceLock;

    #[allow(clippy::upper_case_acronyms)]
    type HANDLE = *mut c_void;

    type WlanOpenHandleFn =
        unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut HANDLE) -> u32;
    type WlanCloseHandleFn = unsafe extern "system" fn(HANDLE, *mut c_void) -> u32;
    type WlanEnumInterfacesFn =
        unsafe extern "system" fn(HANDLE, *mut c_void, *mut *mut WlanInterfaceInfoList) -> u32;
    type WlanQueryInterfaceFn = unsafe extern "system" fn(
        HANDLE,
        *const Guid,
        u32,
        *mut c_void,
        *mut u32,
        *mut *mut c_void,
        *mut u32,
    ) -> u32;
    type WlanFreeMemoryFn = unsafe extern "system" fn(*mut c_void);

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExA(
            lp_lib_file_name: *const c_char,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
    }

    struct WlanFns {
        open_handle: WlanOpenHandleFn,
        close_handle: WlanCloseHandleFn,
        enum_interfaces: WlanEnumInterfacesFn,
        query_interface: WlanQueryInterfaceFn,
        free_memory: WlanFreeMemoryFn,
    }

    // SAFETY: Function pointers live in `wlanapi.dll`, which is never unloaded after caching.
    unsafe impl Send for WlanFns {}
    unsafe impl Sync for WlanFns {}

    static WLAN_FNS: OnceLock<Option<WlanFns>> = OnceLock::new();

    fn wlan_fns() -> Option<&'static WlanFns> {
        WLAN_FNS
            .get_or_init(|| {
                // SAFETY: `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts resolution to System32.
                // Null indicates `wlanapi.dll` is not installed on this Windows SKU.
                let module = unsafe {
                    LoadLibraryExA(
                        c"wlanapi.dll".as_ptr(),
                        ptr::null_mut(),
                        LOAD_LIBRARY_SEARCH_SYSTEM32,
                    )
                };
                if module.is_null() {
                    return None;
                }
                // SAFETY: Each symbol matches Microsoft's documented `wlanapi.h` ABI.
                unsafe {
                    let open_p = GetProcAddress(module, c"WlanOpenHandle".as_ptr());
                    let close_p = GetProcAddress(module, c"WlanCloseHandle".as_ptr());
                    let enum_p = GetProcAddress(module, c"WlanEnumInterfaces".as_ptr());
                    let query_p = GetProcAddress(module, c"WlanQueryInterface".as_ptr());
                    let free_p = GetProcAddress(module, c"WlanFreeMemory".as_ptr());
                    if open_p.is_null()
                        || close_p.is_null()
                        || enum_p.is_null()
                        || query_p.is_null()
                        || free_p.is_null()
                    {
                        return None;
                    }
                    Some(WlanFns {
                        open_handle: std::mem::transmute::<*mut c_void, WlanOpenHandleFn>(open_p),
                        close_handle: std::mem::transmute::<*mut c_void, WlanCloseHandleFn>(
                            close_p,
                        ),
                        enum_interfaces: std::mem::transmute::<*mut c_void, WlanEnumInterfacesFn>(
                            enum_p,
                        ),
                        query_interface: std::mem::transmute::<*mut c_void, WlanQueryInterfaceFn>(
                            query_p,
                        ),
                        free_memory: std::mem::transmute::<*mut c_void, WlanFreeMemoryFn>(free_p),
                    })
                }
            })
            .as_ref()
    }

    struct WlanHandleGuard<'a> {
        fns: &'a WlanFns,
        handle: HANDLE,
    }

    impl Drop for WlanHandleGuard<'_> {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` came from a successful `WlanOpenHandle` call.
                unsafe {
                    (self.fns.close_handle)(self.handle, ptr::null_mut());
                }
            }
        }
    }

    struct WlanMemGuard<'a> {
        fns: &'a WlanFns,
        ptr: *mut c_void,
    }

    impl Drop for WlanMemGuard<'_> {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by `wlanapi.dll` and is freed exactly once.
                unsafe {
                    (self.fns.free_memory)(self.ptr);
                }
            }
        }
    }

    fn query_opcode_copy<T: Copy>(
        fns: &WlanFns,
        handle: HANDLE,
        guid: &Guid,
        opcode: u32,
    ) -> Option<T> {
        let mut data_size: u32 = 0;
        let mut data_ptr: *mut c_void = ptr::null_mut();
        let mut value_type: u32 = 0;
        // SAFETY: `handle` is open and `guid` is valid for the duration of the call.
        let rc = unsafe {
            (fns.query_interface)(
                handle,
                guid,
                opcode,
                ptr::null_mut(),
                &mut data_size,
                &mut data_ptr,
                &mut value_type,
            )
        };
        let _guard = WlanMemGuard { fns, ptr: data_ptr };
        if rc != 0 || data_ptr.is_null() || (data_size as usize) < size_of::<T>() {
            return None;
        }
        // SAFETY: `data_ptr` is valid for at least `size_of::<T>()` bytes per `data_size`.
        Some(unsafe { ptr::read_unaligned(data_ptr as *const T) })
    }

    pub(super) fn query_all() -> Vec<([u8; 16], WifiLinkData)> {
        let Some(fns) = wlan_fns() else {
            return Vec::new();
        };
        let mut negotiated: u32 = 0;
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: Client version 2 targets Windows Vista and later Native Wifi API.
        let rc = unsafe { (fns.open_handle)(2, ptr::null_mut(), &mut negotiated, &mut handle) };
        if rc != 0 || handle.is_null() {
            return Vec::new();
        }
        let _handle_guard = WlanHandleGuard { fns, handle };

        let mut list_ptr: *mut WlanInterfaceInfoList = ptr::null_mut();
        // SAFETY: `handle` is open; `list_ptr` is freed unconditionally by `WlanMemGuard`.
        let rc = unsafe { (fns.enum_interfaces)(handle, ptr::null_mut(), &mut list_ptr) };
        let _list_guard = WlanMemGuard {
            fns,
            ptr: list_ptr as *mut c_void,
        };
        if rc != 0 || list_ptr.is_null() {
            return Vec::new();
        }

        let mut out = Vec::new();
        // SAFETY: `rc == 0` guarantees `list_ptr` holds `dw_number_of_items` contiguous
        // `WlanInterfaceInfo` entries starting at `interface_info`.
        let infos: Vec<WlanInterfaceInfo> = unsafe {
            let count = (*list_ptr).dw_number_of_items as usize;
            let base = ptr::addr_of!((*list_ptr).interface_info) as *const WlanInterfaceInfo;
            (0..count).map(|i| *base.add(i)).collect()
        };

        for info in infos {
            if info.is_state != WLAN_INTERFACE_STATE_CONNECTED {
                continue;
            }
            let Some(conn) = query_opcode_copy::<WlanConnectionAttributes>(
                fns,
                handle,
                &info.interface_guid,
                WLAN_INTF_OPCODE_CURRENT_CONNECTION,
            ) else {
                continue;
            };
            if conn.is_state != WLAN_INTERFACE_STATE_CONNECTED {
                continue;
            }
            let assoc = conn.wlan_association_attributes;
            let ssid = decode_dot11_ssid(assoc.dot11_ssid.u_ssid_length, &assoc.dot11_ssid.uc_ssid);
            let channel = query_opcode_copy::<u32>(
                fns,
                handle,
                &info.interface_guid,
                WLAN_INTF_OPCODE_CHANNEL_NUMBER,
            );
            let rssi_dbm =
                query_opcode_copy::<i32>(fns, handle, &info.interface_guid, WLAN_INTF_OPCODE_RSSI);
            let data = build_windows_wifi_link(
                ssid,
                assoc.dot11_phy_type,
                assoc.wlan_signal_quality,
                assoc.ul_rx_rate,
                assoc.ul_tx_rate,
                channel,
                rssi_dbm,
            );
            out.push((info.interface_guid.to_bytes(), data));
        }

        out
    }
}

/// Queries all connected Windows WLAN interfaces keyed by raw 16-byte `InterfaceGuid`.
#[cfg(target_os = "windows")]
#[allow(dead_code)]
pub(crate) fn query_all_wifi_links() -> Vec<([u8; 16], WifiLinkData)> {
    win_api::query_all()
}

/// Detects the primary connected Wi-Fi link on Windows via `wlanapi.dll` without spawning `netsh`.
#[cfg(target_os = "windows")]
pub(crate) fn detect_wifi_windows() -> Option<String> {
    let links = win_api::query_all();
    let (_, data) = links.into_iter().next()?;
    let ssid = data.ssid.as_deref().unwrap_or("Connected");
    match crate::network::format_wifi_link_data(&data) {
        Some(summary) => Some(format!("{ssid} ({summary})")),
        None => data.ssid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn wlan_struct_layouts_match_windows_abi() {
        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(size_of::<WlanInterfaceInfo>(), 532);
        assert_eq!(offset_of!(WlanInterfaceInfo, is_state), 528);
        assert_eq!(size_of::<WlanInterfaceInfoList>(), 540);
        assert_eq!(offset_of!(WlanInterfaceInfoList, interface_info), 8);
        assert_eq!(size_of::<Dot11Ssid>(), 36);
        assert_eq!(offset_of!(Dot11Ssid, uc_ssid), 4);
        assert_eq!(size_of::<WlanAssociationAttributes>(), 68);
        assert_eq!(offset_of!(WlanAssociationAttributes, dot11_phy_type), 48);
        assert_eq!(
            offset_of!(WlanAssociationAttributes, wlan_signal_quality),
            56
        );
        assert_eq!(offset_of!(WlanAssociationAttributes, ul_rx_rate), 60);
        assert_eq!(offset_of!(WlanAssociationAttributes, ul_tx_rate), 64);
        assert_eq!(size_of::<WlanSecurityAttributes>(), 16);
        assert_eq!(size_of::<WlanConnectionAttributes>(), 604);
        assert_eq!(
            offset_of!(WlanConnectionAttributes, wlan_association_attributes),
            520
        );
        assert_eq!(
            offset_of!(WlanConnectionAttributes, wlan_security_attributes),
            588
        );
    }

    #[test]
    fn dot11_helpers_decode_ssid_phy_and_avoid_6ghz_channel_guess() {
        let mut raw = [0u8; DOT11_SSID_MAX_LENGTH];
        raw[..8].copy_from_slice(b"TestWiFi");
        assert_eq!(decode_dot11_ssid(8, &raw).as_deref(), Some("TestWiFi"));
        assert_eq!(decode_dot11_ssid(0, &raw), None);
        assert_eq!(decode_dot11_ssid(99, &[0u8; DOT11_SSID_MAX_LENGTH]), None);

        assert_eq!(dot11_phy_type_label(8), Some("802.11ac"));
        assert_eq!(dot11_phy_type_label(10), Some("802.11ax"));
        assert_eq!(dot11_phy_type_label(11), Some("802.11be"));
        assert_eq!(dot11_phy_type_label(99), None);

        // Pre-HE 802.11ac channel 149 safely resolves to 5745 MHz.
        let ac = build_windows_wifi_link(
            Some("TestWiFi".to_string()),
            8,
            88,
            866_700,
            433_300,
            Some(149),
            Some(-54),
        );
        assert_eq!(ac.freq_mhz, Some(5745));
        assert_eq!(ac.channel, Some(149));
        assert_eq!(ac.rx_bitrate_mbps, Some(866.7));
        assert_eq!(ac.tx_bitrate_mbps, Some(433.3));
        assert_eq!(ac.signal_dbm, Some(-54));
        assert_eq!(ac.signal_pct, Some(88));
        assert_eq!(ac.phy_standard.as_deref(), Some("802.11ac"));

        // HE 802.11ax channel 37 could be 6 GHz — leave freq_mhz unset rather than guessing.
        let he = build_windows_wifi_link(
            Some("TestWiFi".to_string()),
            10,
            120,
            2_401_900,
            0,
            Some(37),
            Some(0),
        );
        assert_eq!(he.freq_mhz, None);
        assert_eq!(he.channel, Some(37));
        assert_eq!(he.signal_pct, Some(100));
        assert_eq!(he.signal_dbm, None);
        assert_eq!(he.tx_bitrate_mbps, None);
    }

    #[test]
    fn guid_to_bytes_matches_little_endian_windows_layout() {
        let g = Guid {
            data1: 0x1122_3344,
            data2: 0x5566,
            data3: 0x7788,
            data4: [0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01],
        };
        assert_eq!(
            g.to_bytes(),
            [
                0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
                0xFF, 0x01
            ]
        );
    }
}
