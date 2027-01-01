// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS framework FFI helpers shared across detection modules.
//!
//! Wraps CoreFoundation, IOKit, CoreAudio, and CoreGraphics C APIs into safe
//! Rust functions. Mirrors the `win_reg` pattern: raw `extern "C"` blocks at
//! module level, followed by safe public wrappers.
//!
//! Memory rules:
//! - CF objects from "Create" / "Copy" functions are owned; drop via `CFRelease`.
//! - CF objects from "Get" functions are borrowed; do NOT release.
//! - IOKit service/iterator ports must be released with `IOObjectRelease`.
//! - `IOServiceGetMatchingServices` consumes the matching dict (do not CFRelease).

use std::ffi::{c_void, CString};
use std::ptr;

// ─── CoreFoundation types ────────────────────────────────────────────────────

pub type CFTypeRef = *const c_void;
pub type CFStringRef = *const c_void;
pub type CFMutableDictionaryRef = *mut c_void;
pub type CFDictionaryRef = *const c_void;
pub type CFAllocatorRef = *const c_void;
pub type CFDataRef = *const c_void;
pub type CFBooleanRef = *const c_void;
pub type CFNumberRef = *const c_void;
#[allow(non_upper_case_globals)]
pub const kCFNumberSInt32Type: i32 = 3;
#[allow(non_upper_case_globals)]
pub const kCFNumberSInt64Type: i32 = 4;
#[allow(non_upper_case_globals)]
pub const kCFNumberFloat64Type: i32 = 6;
#[allow(non_upper_case_globals)]
pub const kCFStringEncodingUTF8: u32 = 0x08000100;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    pub static kCFAllocatorDefault: CFAllocatorRef;

    pub fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const i8,
        encoding: u32,
    ) -> CFStringRef;
    pub fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut i8,
        buffer_size: isize,
        encoding: u32,
    ) -> bool;
    pub fn CFStringGetLength(the_string: CFStringRef) -> isize;
    pub fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
    pub fn CFDataGetLength(the_data: CFDataRef) -> isize;
    pub fn CFGetTypeID(cf: CFTypeRef) -> usize;
    pub fn CFStringGetTypeID() -> usize;
    pub fn CFDataGetTypeID() -> usize;
    pub fn CFBooleanGetTypeID() -> usize;
    pub fn CFNumberGetTypeID() -> usize;
    pub fn CFDictionaryGetTypeID() -> usize;
    pub fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    pub fn CFBooleanGetValue(boolean: CFBooleanRef) -> bool;
    pub fn CFNumberGetValue(number: CFNumberRef, the_type: i32, value_ptr: *mut c_void) -> bool;
    pub fn CFNumberCreate(
        alloc: CFAllocatorRef,
        the_type: i32,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
    pub fn CFDictionarySetValue(the_dict: CFMutableDictionaryRef, key: CFTypeRef, value: CFTypeRef);
    pub fn CFRelease(cf: CFTypeRef);

    pub static kCFPreferencesAnyApplication: CFStringRef;
    pub static kCFPreferencesCurrentUser: CFStringRef;
    pub static kCFPreferencesAnyHost: CFStringRef;
    pub fn CFPreferencesCopyValue(
        key: CFStringRef,
        application_id: CFStringRef,
        user_name: CFStringRef,
        host_name: CFStringRef,
    ) -> CFTypeRef;
}

// ─── CoreFoundation safe helpers ─────────────────────────────────────────────

/// RAII wrapper for a CF object that must be released with `CFRelease`.
pub struct OwnedCF(pub CFTypeRef);
impl Drop for OwnedCF {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

/// Convert a `CFStringRef` to a Rust `String`. Does not release the ref.
pub unsafe fn cf_string_to_rust(s: CFStringRef) -> Option<String> {
    if s.is_null() {
        return None;
    }
    let len = CFStringGetLength(s);
    if len <= 0 {
        return None;
    }
    // Each UTF-8 char can be up to 4 bytes; add room for null terminator.
    let buf_size = (len * 4 + 1) as usize;
    let mut buf = vec![0i8; buf_size];
    let ok = CFStringGetCString(
        s,
        buf.as_mut_ptr(),
        buf_size as isize,
        kCFStringEncodingUTF8,
    );
    if !ok {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, end) };
    String::from_utf8(bytes.to_vec()).ok()
}

/// Convert a `CFDataRef` of ASCII bytes to a Rust `String`. Does not release.
pub unsafe fn cf_data_to_string(d: CFDataRef) -> Option<String> {
    if d.is_null() {
        return None;
    }
    let len = CFDataGetLength(d) as usize;
    if len == 0 {
        return None;
    }
    let ptr = CFDataGetBytePtr(d);
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    // Strip null terminators and non-printable bytes
    let s = String::from_utf8_lossy(bytes);
    let trimmed = s.trim_matches(|c: char| c == '\0' || !c.is_ascii_graphic() && c != ' ');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Create a temporary CFStringRef from a Rust &str, call `f`, then release it.
unsafe fn with_cfstring<F, R>(s: &str, f: F) -> R
where
    F: FnOnce(CFStringRef) -> R,
{
    let cs = CString::new(s).unwrap_or_default();
    let cf = CFStringCreateWithCString(kCFAllocatorDefault, cs.as_ptr(), kCFStringEncodingUTF8);
    let result = f(cf);
    if !cf.is_null() {
        CFRelease(cf as CFTypeRef);
    }
    result
}

// ─── IOKit types ─────────────────────────────────────────────────────────────

pub type IOService = u32;
pub type IOIterator = u32;
pub const MACH_PORT_NULL: u32 = 0;
// IOKIT_MAIN_PORT == kIOMasterPortDefault == 0 on all macOS versions.
// IOKIT_MAIN_PORT was introduced as an exported symbol in macOS 12; using the
// literal avoids a link error when the SDK deployment target is macOS 11.
const IOKIT_MAIN_PORT: u32 = 0;

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    pub fn IOServiceMatching(name: *const i8) -> CFMutableDictionaryRef;
    pub fn IOServiceGetMatchingService(main_port: u32, matching: CFDictionaryRef) -> IOService;
    pub fn IOServiceGetMatchingServices(
        main_port: u32,
        matching: CFDictionaryRef,
        existing: *mut IOIterator,
    ) -> i32;
    pub fn IOIteratorNext(iter: IOIterator) -> IOService;
    pub fn IOObjectRelease(obj: u32) -> i32;
    pub fn IORegistryEntryCreateCFProperty(
        entry: IOService,
        key: CFStringRef,
        allocator: CFAllocatorRef,
        options: u32,
    ) -> CFTypeRef;
    pub fn IORegistryEntryFromPath(main_port: u32, path: *const i8) -> IOService;
    pub fn IORegistryEntryGetChildIterator(
        entry: IOService,
        plane: *const i8,
        iter: *mut IOIterator,
    ) -> i32;
    pub fn IORegistryEntryGetParentEntry(
        entry: IOService,
        plane: *const i8,
        parent: *mut IOService,
    ) -> i32;
    /// `name` must point to an `io_name_t`, i.e. a 128-byte buffer.
    pub fn IORegistryEntryGetName(entry: IOService, name: *mut i8) -> i32;
    #[cfg(feature = "live")]
    pub fn IOObjectGetClass(obj: IOService, class_name: *mut i8) -> i32;
    #[cfg(feature = "live")]
    pub fn IORegistryEntryGetRegistryEntryID(entry: IOService, entry_id: *mut u64) -> i32;
    #[cfg(feature = "live")]
    pub fn IOServiceOpen(
        service: IOService,
        owning_task: u32,
        connect_type: u32,
        connect: *mut u32,
    ) -> i32;
    #[cfg(feature = "live")]
    pub fn IOServiceClose(connect: u32) -> i32;
    #[cfg(feature = "live")]
    pub fn IOConnectCallStructMethod(
        connection: u32,
        selector: u32,
        input_struct: *const c_void,
        input_struct_cnt: usize,
        output_struct: *mut c_void,
        output_struct_cnt: *mut usize,
    ) -> i32;
}

/// Read an IOKit registry property as a Rust String (handles CFString and CFData).
pub unsafe fn iokit_property_as_string(entry: IOService, key: &str) -> Option<String> {
    if entry == MACH_PORT_NULL {
        return None;
    }
    let val = with_cfstring(key, |k| {
        IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
    });
    if val.is_null() {
        return None;
    }
    let _owned = OwnedCF(val);
    let type_id = CFGetTypeID(val);
    if type_id == CFStringGetTypeID() {
        cf_string_to_rust(val as CFStringRef)
    } else if type_id == CFDataGetTypeID() {
        cf_data_to_string(val as CFDataRef)
    } else {
        None
    }
}

/// Read an IOKit registry property as a u64 (handles CFData bytes and CFNumber).
pub unsafe fn iokit_property_as_u64(entry: IOService, key: &str) -> Option<u64> {
    if entry == MACH_PORT_NULL {
        return None;
    }
    let val = with_cfstring(key, |k| {
        IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
    });
    if val.is_null() {
        return None;
    }
    let _owned = OwnedCF(val);
    let type_id = CFGetTypeID(val);
    if type_id == CFDataGetTypeID() {
        let len = CFDataGetLength(val as CFDataRef) as usize;
        let ptr = CFDataGetBytePtr(val as CFDataRef);
        match len {
            8 => {
                let mut arr = [0u8; 8];
                ptr::copy_nonoverlapping(ptr, arr.as_mut_ptr(), 8);
                Some(u64::from_le_bytes(arr))
            }
            4 => {
                let mut arr = [0u8; 4];
                ptr::copy_nonoverlapping(ptr, arr.as_mut_ptr(), 4);
                Some(u32::from_le_bytes(arr) as u64)
            }
            _ => None,
        }
    } else if type_id == CFNumberGetTypeID() {
        let mut v: i64 = 0;
        CFNumberGetValue(
            val as CFNumberRef,
            4, /* kCFNumberSInt64Type */
            &mut v as *mut i64 as *mut c_void,
        );
        if v > 0 {
            Some(v as u64)
        } else {
            None
        }
    } else {
        None
    }
}

/// Read an IOKit registry property as bool (handles CFBoolean).
pub unsafe fn iokit_property_as_bool(entry: IOService, key: &str) -> Option<bool> {
    if entry == MACH_PORT_NULL {
        return None;
    }
    let val = with_cfstring(key, |k| {
        IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
    });
    if val.is_null() {
        return None;
    }
    let _owned = OwnedCF(val);
    if CFGetTypeID(val) == CFBooleanGetTypeID() {
        Some(CFBooleanGetValue(val as CFBooleanRef))
    } else {
        None
    }
}

// ─── BIOS & Platform — IODeviceTree ──────────────────────────────────────────

/// Split an Apple Silicon `system-firmware-version` string (e.g. `"mBoot-20457.41.3"` or
/// `"iBoot-10151.140.19"`) into `(bios_display, bootmgr_display)`.
///
/// Pure helper so the Apple Silicon firmware/bootmgr parsing is unit-tested on all platforms.
pub fn parse_apple_silicon_firmware(raw: &str) -> (Option<String>, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some((prefix, ver)) = trimmed.split_once('-') {
        let prefix = prefix.trim();
        let ver = ver.trim();
        if !prefix.is_empty() && !ver.is_empty() {
            return (Some(format!("{prefix} {ver}")), Some(prefix.to_string()));
        }
    }
    (Some(trimmed.to_string()), None)
}

/// Read the system firmware version from `IODeviceTree:/rom` (Intel Macs) or
/// `IODeviceTree:/chosen`'s `system-firmware-version` (Apple Silicon Macs, e.g.
/// `"mBoot 20457.41.3"`).
pub fn get_firmware_version() -> Option<String> {
    // SAFETY: `path` byte literals are NUL-terminated; registry entries are checked against
    // `MACH_PORT_NULL` and released via `IOObjectRelease` before returning.
    unsafe {
        let rom_path = b"IODeviceTree:/rom\0";
        let rom_entry = IORegistryEntryFromPath(IOKIT_MAIN_PORT, rom_path.as_ptr() as *const i8);
        if rom_entry != MACH_PORT_NULL {
            let ver = iokit_property_as_string(rom_entry, "version");
            IOObjectRelease(rom_entry);
            if ver.is_some() {
                return ver;
            }
        }

        let chosen_path = b"IODeviceTree:/chosen\0";
        let chosen_entry =
            IORegistryEntryFromPath(IOKIT_MAIN_PORT, chosen_path.as_ptr() as *const i8);
        if chosen_entry == MACH_PORT_NULL {
            return None;
        }
        let raw = iokit_property_as_string(chosen_entry, "system-firmware-version")
            .or_else(|| iokit_property_as_string(chosen_entry, "iboot-version"));
        IOObjectRelease(chosen_entry);
        raw.and_then(|s| parse_apple_silicon_firmware(&s).0)
    }
}

/// Read the boot manager name on macOS (`"mBoot"` or `"iBoot"` on Apple Silicon from
/// `IODeviceTree:/chosen`'s `system-firmware-version`, falling back to `"Apple Boot ROM"`).
pub fn get_macos_bootmgr() -> String {
    // SAFETY: `chosen_path` is NUL-terminated; entry is checked and released via `IOObjectRelease`.
    unsafe {
        let chosen_path = b"IODeviceTree:/chosen\0";
        let chosen_entry =
            IORegistryEntryFromPath(IOKIT_MAIN_PORT, chosen_path.as_ptr() as *const i8);
        if chosen_entry != MACH_PORT_NULL {
            let raw = iokit_property_as_string(chosen_entry, "system-firmware-version");
            IOObjectRelease(chosen_entry);
            if let Some(s) = raw {
                if let Some(mgr) = parse_apple_silicon_firmware(&s).1 {
                    return mgr;
                }
            }
        }
    }
    "Apple Boot ROM".to_string()
}

/// Hardware model, marketing product description, board identifier, and battery flag read
/// from `IODeviceTree:/` and `IODeviceTree:/product`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacPlatformInfo {
    /// Model identifier, e.g. `"Mac15,6"` or `"MacBookPro18,3"`.
    pub model: Option<String>,
    /// Marketing product description, e.g. `"MacBook Pro (14-inch, Nov 2023)"`.
    pub product_name: Option<String>,
    /// Board / target sub-type identifier, e.g. `"J514sAP"`.
    pub board_id: Option<String>,
    /// Whether `IODeviceTree:/product` reports `"builtin-battery" = 1`.
    pub builtin_battery: bool,
}

/// Read [`MacPlatformInfo`] from `IODeviceTree:/` and `IODeviceTree:/product` without
/// spawning a `sysctl` subprocess.
pub fn get_macos_platform_info() -> MacPlatformInfo {
    let mut info = MacPlatformInfo::default();
    // SAFETY: Paths are NUL-terminated literals; each non-null registry entry is released.
    unsafe {
        let root_path = b"IODeviceTree:/\0";
        let root = IORegistryEntryFromPath(IOKIT_MAIN_PORT, root_path.as_ptr() as *const i8);
        if root != MACH_PORT_NULL {
            info.model = iokit_property_as_string(root, "model");
            info.board_id = iokit_property_as_string(root, "target-sub-type")
                .or_else(|| iokit_property_as_string(root, "board-id"));
            IOObjectRelease(root);
        }

        let prod_path = b"IODeviceTree:/product\0";
        let prod = IORegistryEntryFromPath(IOKIT_MAIN_PORT, prod_path.as_ptr() as *const i8);
        if prod != MACH_PORT_NULL {
            info.product_name = iokit_property_as_string(prod, "product-description")
                .or_else(|| iokit_property_as_string(prod, "product-name"));
            if info.board_id.is_none() {
                info.board_id = iokit_property_as_string(prod, "unique-model");
            }
            if info.model.is_none() {
                info.model = iokit_property_as_string(prod, "fdr-product-type");
            }
            info.builtin_battery = iokit_property_as_u64(prod, "builtin-battery") == Some(1);
            IOObjectRelease(prod);
        }
    }
    info
}

/// Detect Apple's hardware security module (Secure Enclave Processor / T2) for the `TPM`
/// field on macOS.
///
/// Matches `fastfetch`'s macOS TPM detection: checks for the `AppleSEPManager` IOKit
/// service, reporting `"Apple Silicon Security"` on `aarch64` and `"Apple T2 Security"`
/// on `x86_64`.
pub fn get_macos_tpm() -> Option<String> {
    // SAFETY: `IOServiceMatching` creates a dictionary consumed by `IOServiceGetMatchingService`;
    // a non-null service port is immediately released via `IOObjectRelease`.
    unsafe {
        let name = b"AppleSEPManager\0";
        let matching = IOServiceMatching(name.as_ptr() as *const i8);
        if matching.is_null() {
            return None;
        }
        let service = IOServiceGetMatchingService(IOKIT_MAIN_PORT, matching as CFDictionaryRef);
        if service == MACH_PORT_NULL {
            return None;
        }
        IOObjectRelease(service);
        #[cfg(target_arch = "aarch64")]
        {
            Some("Apple Silicon Security".to_string())
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Some("Apple T2 Security".to_string())
        }
    }
}

/// Read the macOS build version (e.g. `"26B123"`) via `sysctlbyname("kern.osversion")`.
pub fn get_macos_os_build() -> Option<String> {
    extern "C" {
        fn sysctlbyname(
            name: *const i8,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> i32;
    }
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    // SAFETY: `name` is NUL-terminated and `buf` is a writable 64-byte stack buffer.
    let rc = unsafe {
        sysctlbyname(
            c"kern.osversion".as_ptr(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let end = buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
    let s = std::str::from_utf8(&buf[..end]).ok()?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

// ─── Unified memory — IODeviceTree:/chosen ───────────────────────────────────

/// Read Apple Silicon's unified-memory size in bytes, its type (e.g. `LPDDR5`), and optional
/// DRAM manufacturer (e.g. `Hynix`) from `IODeviceTree:/chosen`'s `dram-size`, `dram-type`,
/// and `dram-vendor`. Intel Macs publish none of these, so this returns `None` there.
pub fn get_dram_size_and_type() -> Option<(u64, String, Option<String>)> {
    // SAFETY: `path` is a NUL-terminated byte string that outlives the call; the entry is
    // checked against MACH_PORT_NULL before use and released exactly once; the property
    // helpers check the CF type and length before reading and release what they copy.
    unsafe {
        let path = b"IODeviceTree:/chosen\0";
        let entry = IORegistryEntryFromPath(IOKIT_MAIN_PORT, path.as_ptr() as *const i8);
        if entry == MACH_PORT_NULL {
            return None;
        }
        let size = iokit_property_as_u64(entry, "dram-size");
        let mem_type = iokit_property_as_string(entry, "dram-type");
        let vendor = iokit_property_as_string(entry, "dram-vendor");
        IOObjectRelease(entry);
        Some((size?, mem_type?, vendor))
    }
}

// ─── GPU — IOPCIDevice + AGXAccelerator ──────────────────────────────────────

/// Parse the maximum GPU clock frequency in MHz from `IODeviceTree:/arm-io/sgx`'s
/// `perf-states` (M3/M4) or `voltage-states9` (M1/M2) byte buffer.
///
/// Each state is an 8-byte `(freq_hz: u32, millivolts: u32)` little-endian pair. Returns
/// the highest valid frequency in MHz (`100..=10_000` MHz).
pub fn parse_sgx_max_freq_mhz(bytes: &[u8]) -> Option<u64> {
    let mut max_hz: u64 = 0;
    for chunk in bytes.as_chunks::<8>().0 {
        let hz = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
        if (100_000_000..=10_000_000_000).contains(&hz) && hz > max_hz {
            max_hz = hz;
        }
    }
    (max_hz > 0).then_some(max_hz / 1_000_000)
}

/// Raw GPU metadata read from IOKit `AGXAccelerator` or `IOPCIDevice`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacGpuRaw {
    pub name: String,
    pub vram_bytes: Option<u64>,
    pub cores: Option<u32>,
    pub clock_mhz: Option<u32>,
    pub gpu_type: Option<String>,
}

/// Parse valid MHz frequencies from an Apple Silicon `pmgr` / `sgx` `voltage-states*` or
/// `perf-states` buffer (8-byte little-endian `(freq_hz: u32, millivolts: u32)` pairs).
pub fn parse_pmgr_voltage_states_mhz(bytes: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    for chunk in bytes.as_chunks::<8>().0 {
        let hz = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
        let mhz = hz / 1_000_000;
        if (50..=10_000).contains(&mhz) {
            out.push(mhz);
        }
    }
    out
}

/// Derive the overall `(min_khz, max_khz)` CPU frequency range from Apple Silicon E/P DVFS tables.
pub fn apple_silicon_cpu_freq_range_khz(e_mhz: &[u64], p_mhz: &[u64]) -> Option<(u64, u64)> {
    let mut min_mhz = u64::MAX;
    let mut max_mhz = 0u64;
    for f in e_mhz.iter().chain(p_mhz.iter()).copied().filter(|&f| f > 0) {
        min_mhz = min_mhz.min(f);
        max_mhz = max_mhz.max(f);
    }
    (min_mhz < max_mhz).then_some((min_mhz.saturating_mul(1_000), max_mhz.saturating_mul(1_000)))
}

/// Raw DVFS frequency tables in MHz read from `IODeviceTree:/arm-io/pmgr` and `sgx`.
#[derive(Debug, Clone, Default)]
pub(crate) struct MacDvfsTables {
    pub e_core_mhz: Vec<u64>,
    pub p_core_mhz: Vec<u64>,
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    pub gpu_mhz: Vec<u64>,
}

/// Read an IOKit `CFData` property as owned bytes, releasing the CF object on return.
unsafe fn read_iokit_data_property(entry: IOService, key: &str) -> Option<Vec<u8>> {
    if entry == MACH_PORT_NULL {
        return None;
    }
    let val = with_cfstring(key, |k| {
        IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
    });
    if val.is_null() {
        return None;
    }
    let _owned = OwnedCF(val);
    if CFGetTypeID(val) != CFDataGetTypeID() {
        return None;
    }
    let len = CFDataGetLength(val as CFDataRef);
    let ptr = CFDataGetBytePtr(val as CFDataRef);
    if len <= 0 || ptr.is_null() {
        return None;
    }
    // SAFETY: `CFDataGetBytePtr` returns a valid readable buffer of `len` bytes for the
    // lifetime of `_owned`.
    Some(std::slice::from_raw_parts(ptr, len as usize).to_vec())
}

/// Read Apple Silicon E-core, P-core, and GPU DVFS frequency tables in MHz.
pub(crate) fn get_apple_silicon_dvfs_tables() -> MacDvfsTables {
    let mut tables = MacDvfsTables::default();
    // SAFETY: Paths are NUL-terminated literals; every non-null registry entry is released via
    // `OwnedIOObject` and every `CFData` property via `OwnedCF` inside `read_iokit_data_property`.
    unsafe {
        let pmgr = IORegistryEntryFromPath(IOKIT_MAIN_PORT, c"IODeviceTree:/arm-io/pmgr".as_ptr());
        let pmgr_guard = (pmgr != MACH_PORT_NULL).then_some(OwnedIOObject(pmgr));
        if let Some(ref g) = pmgr_guard {
            for key in ["voltage-states1-sram", "voltage-states1"] {
                if let Some(bytes) = read_iokit_data_property(g.0, key) {
                    let parsed = parse_pmgr_voltage_states_mhz(&bytes);
                    if !parsed.is_empty() {
                        tables.e_core_mhz = parsed;
                        break;
                    }
                }
            }
            for key in ["voltage-states5-sram", "voltage-states5"] {
                if let Some(bytes) = read_iokit_data_property(g.0, key) {
                    let parsed = parse_pmgr_voltage_states_mhz(&bytes);
                    if !parsed.is_empty() {
                        tables.p_core_mhz = parsed;
                        break;
                    }
                }
            }
        }

        let sgx = IORegistryEntryFromPath(IOKIT_MAIN_PORT, c"IODeviceTree:/arm-io/sgx".as_ptr());
        if sgx != MACH_PORT_NULL {
            let _sgx_guard = OwnedIOObject(sgx);
            for key in ["perf-states", "voltage-states9"] {
                if let Some(bytes) = read_iokit_data_property(sgx, key) {
                    let parsed = parse_pmgr_voltage_states_mhz(&bytes);
                    if !parsed.is_empty() {
                        tables.gpu_mhz = parsed;
                        break;
                    }
                }
            }
        }
        if tables.gpu_mhz.is_empty() {
            if let Some(ref g) = pmgr_guard {
                for key in ["voltage-states9-sram", "voltage-states9"] {
                    if let Some(bytes) = read_iokit_data_property(g.0, key) {
                        let parsed = parse_pmgr_voltage_states_mhz(&bytes);
                        if !parsed.is_empty() {
                            tables.gpu_mhz = parsed;
                            break;
                        }
                    }
                }
            }
        }
    }
    tables
}

/// Return the `(min_khz, max_khz)` CPU frequency range from Apple Silicon `pmgr` DVFS tables.
pub fn get_apple_silicon_cpu_freq_range_khz() -> Option<(u64, u64)> {
    let tables = get_apple_silicon_dvfs_tables();
    apple_silicon_cpu_freq_range_khz(&tables.e_core_mhz, &tables.p_core_mhz)
}

/// Read the maximum GPU clock frequency in MHz from `IODeviceTree:/arm-io/sgx`.
unsafe fn get_sgx_max_freq_mhz() -> Option<u64> {
    let path = b"IODeviceTree:/arm-io/sgx\0";
    let entry = IORegistryEntryFromPath(IOKIT_MAIN_PORT, path.as_ptr() as *const i8);
    if entry == MACH_PORT_NULL {
        return None;
    }
    let mut max_mhz = None;
    for key in ["perf-states", "voltage-states9"] {
        let val = with_cfstring(key, |k| {
            IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
        });
        if !val.is_null() {
            let _owned = OwnedCF(val);
            if CFGetTypeID(val) == CFDataGetTypeID() {
                let len = CFDataGetLength(val as CFDataRef) as usize;
                let ptr = CFDataGetBytePtr(val as CFDataRef);
                if len >= 8 && !ptr.is_null() {
                    let bytes = std::slice::from_raw_parts(ptr, len);
                    if let Some(mhz) = parse_sgx_max_freq_mhz(bytes) {
                        max_mhz = Some(mhz);
                        break;
                    }
                }
            }
        }
    }
    IOObjectRelease(entry);
    max_mhz
}

/// Enumerate GPUs as structured [`MacGpuRaw`] entries.
/// Covers discrete/Intel GPUs (IOPCIDevice, PCI class 0x03) and Apple Silicon (AGXAccelerator).
pub fn get_gpus() -> Vec<MacGpuRaw> {
    let mut gpus = Vec::new();
    // SAFETY: IOKit service iterators and registry entries are checked against `MACH_PORT_NULL`
    // and released via `IOObjectRelease`; matching dicts are consumed by `IOServiceGetMatchingServices`.
    unsafe {
        // Apple Silicon: AGXAccelerator services
        let agx_name = CString::new("AGXAccelerator").unwrap();
        let matching = IOServiceMatching(agx_name.as_ptr());
        if !matching.is_null() {
            let mut iter: IOIterator = MACH_PORT_NULL;
            if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter)
                == 0
            {
                let sgx_mhz = get_sgx_max_freq_mhz().and_then(|m| u32::try_from(m).ok());
                loop {
                    let service = IOIteratorNext(iter);
                    if service == MACH_PORT_NULL {
                        break;
                    }
                    if let Some(name) = iokit_property_as_string(service, "model") {
                        let cores = iokit_property_as_u64(service, "gpu-core-count")
                            .and_then(|c| u32::try_from(c).ok());
                        gpus.push(MacGpuRaw {
                            name,
                            vram_bytes: None, // Unified memory; no discrete VRAM
                            cores,
                            clock_mhz: sgx_mhz,
                            gpu_type: Some("Integrated".to_string()),
                        });
                    }
                    IOObjectRelease(service);
                }
                IOObjectRelease(iter);
            }
        }

        // Discrete / Intel GPUs: IOPCIDevice with PCI class 0x03 (display controller)
        let pci_name = CString::new("IOPCIDevice").unwrap();
        let matching = IOServiceMatching(pci_name.as_ptr());
        if !matching.is_null() {
            let mut iter: IOIterator = MACH_PORT_NULL;
            if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter)
                == 0
            {
                loop {
                    let service = IOIteratorNext(iter);
                    if service == MACH_PORT_NULL {
                        break;
                    }

                    // Check PCI class code: 4-byte big-endian; byte[0] == 0x03 → display
                    let is_display = with_cfstring("class-code", |k| {
                        let v = IORegistryEntryCreateCFProperty(service, k, kCFAllocatorDefault, 0);
                        if v.is_null() {
                            return false;
                        }
                        let _owned = OwnedCF(v);
                        if CFGetTypeID(v) != CFDataGetTypeID() {
                            return false;
                        }
                        let len = CFDataGetLength(v as CFDataRef);
                        if len < 1 {
                            return false;
                        }
                        let ptr = CFDataGetBytePtr(v as CFDataRef);
                        // PCI class stored little-endian: byte[3] is class
                        *ptr.add((len - 1) as usize) == 0x03
                    });

                    if is_display {
                        if let Some(name) = iokit_property_as_string(service, "model") {
                            // Try VRAM properties (discrete GPUs only)
                            let vram =
                                iokit_property_as_u64(service, "VRAM,totalsize").or_else(|| {
                                    iokit_property_as_u64(service, "VRAM,totalMB")
                                        .map(|mb| mb * 1024 * 1024)
                                });
                            gpus.push(MacGpuRaw {
                                name,
                                vram_bytes: vram,
                                cores: None,
                                clock_mhz: None,
                                gpu_type: None,
                            });
                        }
                    }
                    IOObjectRelease(service);
                }
                IOObjectRelease(iter);
            }
        }
    }
    gpus
}

// ─── Block storage I/O — IOBlockStorageDriver ────────────────────────────────

/// IOKit key for the driver's cumulative statistics dictionary.
const IO_BLOCK_STATISTICS: &str = "Statistics";
/// Key for cumulative bytes read, inside the statistics dictionary.
const IO_BLOCK_BYTES_READ: &str = "Bytes (Read)";
/// Key for cumulative bytes written, inside the statistics dictionary.
const IO_BLOCK_BYTES_WRITTEN: &str = "Bytes (Write)";
/// Key for cumulative read operations, inside the statistics dictionary.
#[cfg(feature = "live")]
const IO_BLOCK_OPS_READ: &str = "Operations (Read)";
/// Key for cumulative write operations, inside the statistics dictionary.
#[cfg(feature = "live")]
const IO_BLOCK_OPS_WRITE: &str = "Operations (Write)";
/// Key for cumulative read time in nanoseconds, inside the statistics dictionary.
#[cfg(feature = "live")]
const IO_BLOCK_TIME_READ: &str = "Total Time (Read)";
/// Key for cumulative write time in nanoseconds, inside the statistics dictionary.
#[cfg(feature = "live")]
const IO_BLOCK_TIME_WRITE: &str = "Total Time (Write)";

/// Extended cumulative block-storage statistics for live telemetry.
#[cfg(feature = "live")]
pub struct MacBlockIoRaw {
    pub device: String,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub reads_completed: Option<u64>,
    pub writes_completed: Option<u64>,
    pub total_time_ns: Option<u64>,
}

/// Read a `u64` out of a CFDictionary by string key.
///
/// Separate from [`iokit_property_as_u64`], which reads a property off a registry *entry*;
/// this reads a value out of a dictionary that is already in hand. The statistics live one
/// level down, so both are needed.
unsafe fn cf_dict_u64(dict: CFDictionaryRef, key: &str) -> Option<u64> {
    if dict.is_null() {
        return None;
    }
    let value = with_cfstring(key, |k| CFDictionaryGetValue(dict, k));
    // Borrowed from the dictionary ("Get" rule) — must NOT be released.
    if value.is_null() || CFGetTypeID(value) != CFNumberGetTypeID() {
        return None;
    }
    let mut out: i64 = 0;
    CFNumberGetValue(
        value as CFNumberRef,
        4, /* kCFNumberSInt64Type */
        &mut out as *mut i64 as *mut c_void,
    );
    // A negative counter is not a small number, it is a broken read; reject rather than
    // wrap it into an enormous u64.
    if out >= 0 {
        Some(out as u64)
    } else {
        None
    }
}

/// Find the BSD device name (`disk0`) for an `IOBlockStorageDriver` service.
///
/// **The name is not on the driver — it is on its child `IOMedia`**, which is why this
/// walks the IOService plane rather than reading a property directly. The first child
/// carrying a `BSD Name` wins; that is the whole-disk media, and its partitions are
/// deeper in the tree, so this cannot accidentally return a partition name.
unsafe fn block_driver_bsd_name(driver: IOService) -> Option<String> {
    let plane = b"IOService\0";
    let mut iter: IOIterator = MACH_PORT_NULL;
    if IORegistryEntryGetChildIterator(driver, plane.as_ptr() as *const i8, &mut iter) != 0 {
        return None;
    }
    let mut found = None;
    loop {
        let child = IOIteratorNext(iter);
        if child == MACH_PORT_NULL {
            break;
        }
        if found.is_none() {
            found = iokit_property_as_string(child, "BSD Name");
        }
        IOObjectRelease(child);
        if found.is_some() {
            break;
        }
    }
    IOObjectRelease(iter);
    found
}

/// Walks every `IOBlockStorageDriver` with a resolvable BSD name and calls `f` with its
/// `(bsd_name, statistics_dict)`.
unsafe fn for_each_block_driver_stats(mut f: impl FnMut(String, CFDictionaryRef)) {
    let class = CString::new("IOBlockStorageDriver").unwrap();
    let matching = IOServiceMatching(class.as_ptr());
    if matching.is_null() {
        return;
    }
    let mut iter: IOIterator = MACH_PORT_NULL;
    // IOServiceGetMatchingServices consumes `matching`; do not release it.
    if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter) != 0 {
        return;
    }
    loop {
        let service = IOIteratorNext(iter);
        if service == MACH_PORT_NULL {
            break;
        }
        if let Some(name) = block_driver_bsd_name(service) {
            let stats = with_cfstring(IO_BLOCK_STATISTICS, |k| {
                IORegistryEntryCreateCFProperty(service, k, kCFAllocatorDefault, 0)
            });
            if !stats.is_null() {
                let _owned = OwnedCF(stats);
                if CFGetTypeID(stats) == CFDictionaryGetTypeID() {
                    f(name, stats as CFDictionaryRef);
                }
            }
        }
        IOObjectRelease(service);
    }
    IOObjectRelease(iter);
}

/// Cumulative per-disk byte counters, as `(bsd_name, bytes_read, bytes_written)`.
///
/// Enumerates `IOBlockStorageDriver` services and reads their `Statistics` dictionary.
/// This is the same source `iostat` reports from; verified against it under a sustained
/// 900 MB/s write (IOKit 947 MB/s vs iostat 896/895/898 MB/s over overlapping windows,
/// both 0 B/s idle).
///
/// **Only drivers with a resolvable BSD name are returned.** A Mac carries several
/// `IOBlockStorageDriver` instances with no attached media — measured here: 4 services,
/// of which 3 had no BSD name and all-zero counters. Reporting those would invent devices
/// that do not exist; skipping them is the `Users: 0` call (v0.6.1) applied again.
///
/// Partitions cannot appear: the counters live on the *driver*, which sits above the
/// whole-disk `IOMedia`, so the double-counting the Linux arm filters for is structurally
/// impossible here rather than merely filtered.
pub fn get_block_storage_io() -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    // SAFETY: `for_each_block_driver_stats` borrows a validated `CFDictionaryRef` for the
    // duration of each callback and releases all owned IOKit/CF handles.
    unsafe {
        for_each_block_driver_stats(|name, dict| {
            // Absent counters read as 0 rather than dropping the device: a disk that has
            // genuinely never been written to is a real state.
            let read = cf_dict_u64(dict, IO_BLOCK_BYTES_READ).unwrap_or(0);
            let written = cf_dict_u64(dict, IO_BLOCK_BYTES_WRITTEN).unwrap_or(0);
            out.push((name, read, written));
        });
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Cumulative per-disk bytes, IOPS counters, and total busy time in nanoseconds.
#[cfg(feature = "live")]
pub fn get_block_storage_io_detailed() -> Vec<MacBlockIoRaw> {
    let mut out = Vec::new();
    // SAFETY: `for_each_block_driver_stats` borrows a validated `CFDictionaryRef` for the
    // duration of each callback and releases all owned IOKit/CF handles.
    unsafe {
        for_each_block_driver_stats(|device, dict| {
            let read_bytes = cf_dict_u64(dict, IO_BLOCK_BYTES_READ).unwrap_or(0);
            let write_bytes = cf_dict_u64(dict, IO_BLOCK_BYTES_WRITTEN).unwrap_or(0);
            let reads_completed = cf_dict_u64(dict, IO_BLOCK_OPS_READ);
            let writes_completed = cf_dict_u64(dict, IO_BLOCK_OPS_WRITE);
            let time_r = cf_dict_u64(dict, IO_BLOCK_TIME_READ);
            let time_w = cf_dict_u64(dict, IO_BLOCK_TIME_WRITE);
            let total_time_ns = match (time_r, time_w) {
                (Some(r), Some(w)) => Some(r.saturating_add(w)),
                (Some(r), None) => Some(r),
                (None, Some(w)) => Some(w),
                (None, None) => None,
            };
            out.push(MacBlockIoRaw {
                device,
                read_bytes,
                write_bytes,
                reads_completed,
                writes_completed,
                total_time_ns,
            });
        });
    }
    out.sort_by(|a, b| a.device.cmp(&b.device));
    out
}

// ─── Physical disks — IOBlockStorageDriver → IOMedia / IOBlockStorageDevice ──

/// One whole disk as IOKit describes it, before `disk.rs` formats or filters it.
///
/// Each field is the IOKit property `diskutil info -plist` reports under the name in
/// brackets, which is what lets the native reader keep the old output exactly:
/// `model` [`MediaName`], `size_bytes` [`TotalSize`], `solid_state` [`SolidState`],
/// `interconnect` [`BusProtocol`, except that disk images read `Virtual Interface` here
/// where diskutil prints `Disk Image`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacDiskRaw {
    /// Whole-disk BSD name (`disk0`); the sort key, so the order matches diskutil's.
    pub bsd_name: String,
    /// `Device Characteristics` → `Product Name`, else the `IOMedia` entry name.
    pub model: String,
    /// The whole-disk `IOMedia`'s `Size`.
    pub size_bytes: Option<u64>,
    /// `Device Characteristics` → `Medium Type` is `Solid State`.
    pub solid_state: bool,
    /// `Protocol Characteristics` → `Physical Interconnect` (`Apple Fabric`, `USB`, …).
    pub interconnect: String,
}

/// Read one string from a dictionary-valued registry property, e.g.
/// `Device Characteristics` → `Product Name`.
unsafe fn iokit_dict_property_string(
    entry: IOService,
    property: &str,
    key: &str,
) -> Option<String> {
    let dict = with_cfstring(property, |k| {
        IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
    });
    if dict.is_null() {
        return None;
    }
    let _owned = OwnedCF(dict);
    if CFGetTypeID(dict) != CFDictionaryGetTypeID() {
        return None;
    }
    cf_dict_string(dict as CFDictionaryRef, key)
}

/// Read one positive `u64` from a dictionary-valued registry property, e.g.
/// `BatteryData` → `DesignCapacity`.
unsafe fn iokit_dict_property_u64(entry: IOService, property: &str, key: &str) -> Option<u64> {
    let dict = with_cfstring(property, |k| {
        IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
    });
    if dict.is_null() {
        return None;
    }
    let _owned = OwnedCF(dict);
    if CFGetTypeID(dict) != CFDictionaryGetTypeID() {
        return None;
    }
    cf_dict_u64(dict as CFDictionaryRef, key).filter(|&v| v > 0)
}

/// The registry entry's own name (`APPLE SSD AP1024Z Media` for a whole-disk `IOMedia`).
unsafe fn iokit_entry_name(entry: IOService) -> Option<String> {
    // io_name_t is char[128]; IORegistryEntryGetName NUL-terminates within it.
    let mut buf = [0i8; 128];
    if IORegistryEntryGetName(entry, buf.as_mut_ptr()) != 0 {
        return None;
    }
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8(bytes).ok().filter(|s| !s.is_empty())
}

/// The first child of `driver` that is a whole-disk `IOMedia` with a BSD name.
/// The caller owns the returned entry and must `IOObjectRelease` it.
unsafe fn block_driver_whole_media(driver: IOService) -> Option<(IOService, String)> {
    let plane = b"IOService\0";
    let mut iter: IOIterator = MACH_PORT_NULL;
    if IORegistryEntryGetChildIterator(driver, plane.as_ptr() as *const i8, &mut iter) != 0 {
        return None;
    }
    let mut found = None;
    loop {
        let child = IOIteratorNext(iter);
        if child == MACH_PORT_NULL {
            break;
        }
        if found.is_none() && iokit_property_as_bool(child, "Whole") == Some(true) {
            if let Some(name) = iokit_property_as_string(child, "BSD Name") {
                found = Some((child, name));
                continue; // keep `child` alive for the caller
            }
        }
        IOObjectRelease(child);
    }
    IOObjectRelease(iter);
    found
}

/// Enumerate whole disks natively, replacing `diskutil list` + one `diskutil info` per disk.
///
/// **Why:** those were N+1 serial process spawns, each a round trip to `diskarbitrationd`,
/// ~0.2 s apiece — 0.97–1.04 s for four whole disks on an M-series Mac, which made
/// `phys-disk` the entire critical path of the default mode. This reads the same
/// properties straight from the registry.
///
/// Walks every `IOBlockStorageDriver` (as [`get_block_storage_io`] does): the whole-disk
/// `IOMedia` is its child and the `IOBlockStorageDevice` carrying the model and bus is its
/// parent. Synthesized APFS container disks are not backed by a driver at all, so they never
/// appear here — the case diskutil marks `VirtualOrPhysical = Virtual`. A driver with no media
/// (an empty SD reader) has no whole-disk child and is skipped, as diskutil skips it. Disk
/// images *are* driver-backed and are returned; `disk.rs` drops them by their interconnect.
pub fn get_physical_disks() -> Vec<MacDiskRaw> {
    let mut out = Vec::new();
    // SAFETY: every IOKit object obtained here (iterator, driver, media, device) is
    // released exactly once on every path; CF values are wrapped in `OwnedCF` or are
    // borrowed from a dictionary that outlives the read, per the module's memory rules.
    unsafe {
        let class = CString::new("IOBlockStorageDriver").unwrap();
        let matching = IOServiceMatching(class.as_ptr());
        if matching.is_null() {
            return out;
        }
        let mut iter: IOIterator = MACH_PORT_NULL;
        // IOServiceGetMatchingServices consumes `matching`; do not release it.
        if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter)
            != 0
        {
            return out;
        }
        let plane = b"IOService\0";
        loop {
            let driver = IOIteratorNext(iter);
            if driver == MACH_PORT_NULL {
                break;
            }
            if let Some((media, bsd_name)) = block_driver_whole_media(driver) {
                let size_bytes = iokit_property_as_u64(media, "Size");
                let media_name = iokit_entry_name(media);
                IOObjectRelease(media);

                let mut device: IOService = MACH_PORT_NULL;
                let (product, medium, interconnect) = if IORegistryEntryGetParentEntry(
                    driver,
                    plane.as_ptr() as *const i8,
                    &mut device,
                ) == 0
                {
                    let r = (
                        iokit_dict_property_string(
                            device,
                            "Device Characteristics",
                            "Product Name",
                        ),
                        iokit_dict_property_string(device, "Device Characteristics", "Medium Type"),
                        iokit_dict_property_string(
                            device,
                            "Protocol Characteristics",
                            "Physical Interconnect",
                        ),
                    );
                    IOObjectRelease(device);
                    r
                } else {
                    (None, None, None)
                };

                out.push(MacDiskRaw {
                    bsd_name,
                    model: product
                        .filter(|p| !p.trim().is_empty())
                        .or(media_name)
                        .unwrap_or_default(),
                    size_bytes,
                    solid_state: medium.as_deref() == Some("Solid State"),
                    interconnect: interconnect.unwrap_or_default(),
                });
            }
            IOObjectRelease(driver);
        }
        IOObjectRelease(iter);
    }
    out.sort_by_key(|d| bsd_disk_sort_key(&d.bsd_name));
    out
}

/// Sort key putting `disk2` before `disk10`, as diskutil lists them.
pub fn bsd_disk_sort_key(name: &str) -> (u64, String) {
    let n = name
        .strip_prefix("disk")
        .and_then(|d| d.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    (n, name.to_string())
}

// ─── Mounted volumes — getfsstat + CFURL browsable/local flags ───────────────

pub type CFURLRef = *const c_void;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFURLVolumeIsBrowsableKey: CFStringRef;
    static kCFURLVolumeIsLocalKey: CFStringRef;
    fn CFArrayCreate(
        alloc: CFAllocatorRef,
        values: *const *const c_void,
        num_values: isize,
        callbacks: *const c_void,
    ) -> CFArrayRef;
    fn CFURLCreateFromFileSystemRepresentation(
        alloc: CFAllocatorRef,
        buffer: *const u8,
        buf_len: isize,
        is_directory: u8,
    ) -> CFURLRef;
    fn CFURLCopyResourcePropertiesForKeys(
        url: CFURLRef,
        keys: CFArrayRef,
        error: *mut *const c_void,
    ) -> CFDictionaryRef;
}

/// One mounted filesystem, as `getfsstat`/`statfs` and CoreFoundation describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacMount {
    pub mount_point: String,
    /// `f_fstypename` (`apfs`, `msdos`, …).
    pub fs_type: String,
    /// `f_blocks * f_bsize` from a fresh `statfs`.
    pub total_bytes: u64,
    /// `f_bavail * f_bsize`: what a non-root user can write, as `df` and fastfetch report it.
    /// Unlike sysinfo's figure this does not count purgeable space.
    pub avail_bytes: u64,
    /// `kCFURLVolumeIsBrowsableKey` (false when absent).
    pub browsable: bool,
    /// `kCFURLVolumeIsLocalKey` (true when absent).
    pub local: bool,
}

/// Read a `CFBoolean` out of a CFDictionary by key. The value is borrowed ("Get" rule).
unsafe fn cf_dict_bool_by_cfkey(dict: CFDictionaryRef, key: CFStringRef) -> Option<bool> {
    let value = CFDictionaryGetValue(dict, key);
    if value.is_null() || CFGetTypeID(value) != CFBooleanGetTypeID() {
        return None;
    }
    Some(CFBooleanGetValue(value as CFBooleanRef))
}

/// `(browsable, local)` for a mount point, from the same two CFURL resource keys sysinfo
/// filtered on. `None` when CoreFoundation cannot describe the volume (sysinfo skipped those).
///
/// **Only these two keys are requested.** sysinfo also asked for
/// `kCFURLVolumeAvailableCapacityForImportantUsageKey`, which costs ~9 ms per volume on first
/// query; that one key was the whole of macOS `--short`'s gap to fastfetch. These two cost
/// ~2 ms for all 13 mounts of an M-series Mac.
unsafe fn volume_browsable_local(mount_point: &[u8], keys: CFArrayRef) -> Option<(bool, bool)> {
    let url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault,
        mount_point.as_ptr(),
        mount_point.len() as isize,
        1,
    );
    if url.is_null() {
        return None;
    }
    let _url = OwnedCF(url);
    let props = CFURLCopyResourcePropertiesForKeys(url, keys, ptr::null_mut());
    if props.is_null() {
        return None;
    }
    let _props = OwnedCF(props);
    Some((
        cf_dict_bool_by_cfkey(props, kCFURLVolumeIsBrowsableKey).unwrap_or(false),
        cf_dict_bool_by_cfkey(props, kCFURLVolumeIsLocalKey).unwrap_or(true),
    ))
}

/// Mounted filesystems with fresh sizes and the browsable/local flags `disk.rs` filters on.
///
/// Replaces `sysinfo::Disks` on macOS, which listed the same mounts (`getfsstat`) but asked
/// CoreFoundation for capacity too. Listing uses `MNT_NOWAIT`, so a hung network or FUSE
/// mount cannot block it; sizes come from a separate `statfs` only for mounts that are local
/// and browsable, because `MNT_NOWAIT`'s cached figures may be stale.
pub fn get_mounts() -> Vec<MacMount> {
    let mut out = Vec::new();
    // SAFETY: `getfsstat` writes at most `bufsize` bytes into a buffer sized for `count`
    // entries, and only the `n` it reports are read. The CF array borrows two global
    // constants (NULL callbacks: nothing to retain), and every CF object created here is
    // released through `OwnedCF`.
    unsafe {
        let count = libc::getfsstat(ptr::null_mut(), 0, libc::MNT_NOWAIT);
        if count < 1 {
            return out;
        }
        let mut buf: Vec<libc::statfs> = Vec::with_capacity(count as usize);
        let bufsize = count * std::mem::size_of::<libc::statfs>() as libc::c_int;
        let n = libc::getfsstat(buf.as_mut_ptr(), bufsize, libc::MNT_NOWAIT);
        if n < 1 {
            return out;
        }
        buf.set_len(n.min(count) as usize);

        let key_values = [kCFURLVolumeIsBrowsableKey, kCFURLVolumeIsLocalKey];
        let keys = CFArrayCreate(
            kCFAllocatorDefault,
            key_values.as_ptr(),
            key_values.len() as isize,
            ptr::null(),
        );
        if keys.is_null() {
            return out;
        }
        let _keys = OwnedCF(keys);

        for entry in &buf {
            let mount = std::ffi::CStr::from_ptr(entry.f_mntonname.as_ptr());
            let Some((browsable, local)) = volume_browsable_local(mount.to_bytes(), keys) else {
                continue;
            };
            let fs_type = std::ffi::CStr::from_ptr(entry.f_fstypename.as_ptr())
                .to_string_lossy()
                .into_owned();
            let (mut total_bytes, mut avail_bytes) = (0, 0);
            if browsable && local {
                let mut st: libc::statfs = std::mem::zeroed();
                if libc::statfs(mount.as_ptr(), &mut st) == 0 {
                    let bsize = st.f_bsize as u64;
                    total_bytes = st.f_blocks.saturating_mul(bsize);
                    avail_bytes = st.f_bavail.saturating_mul(bsize);
                }
            }
            out.push(MacMount {
                mount_point: mount.to_string_lossy().into_owned(),
                fs_type,
                total_bytes,
                avail_bytes,
                browsable,
                local,
            });
        }
    }
    out
}

// ─── HID input devices — IOHIDDevice ─────────────────────────────────────────

/// One HID interface as IOKit reports it: `(product, usage_page, usage)`.
///
/// Returned as raw numbers rather than a classified kind so the classification stays a
/// **pure function** in `input.rs` that a unit test can exercise against a fixture — the
/// `parse_xrandr_displays_with` pattern, and for the same reason: a test must not depend
/// on what happens to be plugged into the machine running it.
pub type HidInterface = (String, i64, i64);

/// Enumerate HID interfaces, as `(product, PrimaryUsagePage, PrimaryUsage)`.
///
/// **macOS exposes one `IOHIDDevice` per HID *interface*, not per physical device**, and
/// that is what makes the macOS classification simpler than the Linux one. A composite
/// peripheral publishes a separate interface for each role it implements, each carrying
/// its own `PrimaryUsage`, so the kernel states the role directly instead of leaving it to
/// be inferred from capability bitmaps.
///
/// Interfaces with no `Product` string are skipped — several Apple internal SPU/SPMI
/// endpoints expose none, and a device that cannot be named cannot usefully be listed.
pub fn get_hid_interfaces() -> Vec<HidInterface> {
    let mut out = Vec::new();
    unsafe {
        let class = CString::new("IOHIDDevice").unwrap();
        let matching = IOServiceMatching(class.as_ptr());
        if matching.is_null() {
            return out;
        }
        let mut iter: IOIterator = MACH_PORT_NULL;
        // IOServiceGetMatchingServices consumes `matching`; do not release it.
        if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter)
            != 0
        {
            return out;
        }
        loop {
            let service = IOIteratorNext(iter);
            if service == MACH_PORT_NULL {
                break;
            }
            if let Some(product) = iokit_property_as_string(service, "Product") {
                let page = iokit_property_as_i64(service, "PrimaryUsagePage");
                let usage = iokit_property_as_i64(service, "PrimaryUsage");
                if let (Some(page), Some(usage)) = (page, usage) {
                    out.push((product, page, usage));
                }
            }
            IOObjectRelease(service);
        }
        IOObjectRelease(iter);
    }
    out
}

/// Read an IOKit registry property as a signed integer.
///
/// Distinct from [`iokit_property_as_u64`], which rejects zero and negative values because
/// its callers treat those as "absent". A HID usage of `0` is a legitimate reading, so this
/// preserves it.
unsafe fn iokit_property_as_i64(entry: IOService, key: &str) -> Option<i64> {
    if entry == MACH_PORT_NULL {
        return None;
    }
    let val = with_cfstring(key, |k| {
        IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
    });
    if val.is_null() {
        return None;
    }
    let _owned = OwnedCF(val);
    if CFGetTypeID(val) != CFNumberGetTypeID() {
        return None;
    }
    let mut out: i64 = 0;
    CFNumberGetValue(
        val as CFNumberRef,
        4, /* kCFNumberSInt64Type */
        &mut out as *mut i64 as *mut c_void,
    )
    .then_some(out)
}

// ─── Backlight brightness — AppleARMBacklight ────────────────────────────────

/// Read the internal display's backlight level as `(value, min, max)`.
///
/// **The classic `IODisplayConnect` / `IODisplayParameters` path does not exist on Apple
/// Silicon** — probed here, along with `AppleBacklightDisplay`, `AppleCLCD2` and
/// `IOMobileFramebufferShim`, and all four returned nothing. The service that does carry
/// it is **`AppleARMBacklight`**, whose `IODisplayParameters` dictionary holds a nested
/// `brightness` sub-dictionary with `value`, `min` and `max` keys.
///
/// Returned as the raw triple rather than a percentage so the arithmetic stays in a pure,
/// unit-tested helper rather than being buried in FFI. Measured on an M3 Pro:
/// `value = 32768, min = 0, max = 65536`.
///
/// An external display has no `AppleARMBacklight` service, so this reports the internal
/// panel only — which is the same scope as the Linux arm's first `/sys/class/backlight`
/// device.
pub fn get_backlight_brightness() -> Option<(i64, i64, i64)> {
    unsafe {
        let class = CString::new("AppleARMBacklight").unwrap();
        let matching = IOServiceMatching(class.as_ptr());
        if matching.is_null() {
            return None;
        }
        let mut iter: IOIterator = MACH_PORT_NULL;
        if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter)
            != 0
        {
            return None;
        }
        let mut found = None;
        loop {
            let service = IOIteratorNext(iter);
            if service == MACH_PORT_NULL {
                break;
            }
            if found.is_none() {
                let params = with_cfstring("IODisplayParameters", |k| {
                    IORegistryEntryCreateCFProperty(service, k, kCFAllocatorDefault, 0)
                });
                if !params.is_null() {
                    let _owned = OwnedCF(params);
                    if CFGetTypeID(params) == CFDictionaryGetTypeID() {
                        // `brightness` is a sub-dictionary, borrowed from its parent —
                        // "Get" semantics, so it must not be released.
                        let brightness = with_cfstring("brightness", |k| {
                            CFDictionaryGetValue(params as CFDictionaryRef, k)
                        });
                        if !brightness.is_null()
                            && CFGetTypeID(brightness) == CFDictionaryGetTypeID()
                        {
                            let dict = brightness as CFDictionaryRef;
                            if let (Some(value), Some(min), Some(max)) = (
                                cf_dict_i64(dict, "value"),
                                cf_dict_i64(dict, "min"),
                                cf_dict_i64(dict, "max"),
                            ) {
                                found = Some((value, min, max));
                            }
                        }
                    }
                }
            }
            IOObjectRelease(service);
            if found.is_some() {
                break;
            }
        }
        IOObjectRelease(iter);
        found
    }
}

/// Read a signed integer out of a CFDictionary by string key.
///
/// Sibling of [`cf_dict_u64`]; separate because a brightness `min` of `0` is meaningful
/// and must not be conflated with "absent".
unsafe fn cf_dict_i64(dict: CFDictionaryRef, key: &str) -> Option<i64> {
    if dict.is_null() {
        return None;
    }
    let value = with_cfstring(key, |k| CFDictionaryGetValue(dict, k));
    if value.is_null() || CFGetTypeID(value) != CFNumberGetTypeID() {
        return None;
    }
    let mut out: i64 = 0;
    CFNumberGetValue(
        value as CFNumberRef,
        4, /* kCFNumberSInt64Type */
        &mut out as *mut i64 as *mut c_void,
    )
    .then_some(out)
}

// ─── Power adapter — IOPowerSources ──────────────────────────────────────────

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOPSCopyExternalPowerAdapterDetails() -> CFDictionaryRef;
}

/// Wattage of the attached external power adapter, or `None` when nothing is attached.
///
/// `IOPSCopyExternalPowerAdapterDetails` returns NULL when the machine is on battery, so
/// absence *is* the "unplugged" signal — there is no separate connected flag to read, and
/// no adapter name to report either. Measured on an M3 Pro on mains: `Watts = 96`,
/// `Current = 4800`, `FamilyCode` — and **no `Name` key at all**, which is why the macOS
/// arm reports wattage where the Linux arm reports a name.
///
/// fastfetch reports `96W` on the same machine, agreeing with this reading.
pub fn get_power_adapter_watts() -> Option<i64> {
    unsafe {
        let details = IOPSCopyExternalPowerAdapterDetails();
        if details.is_null() {
            return None;
        }
        let _owned = OwnedCF(details as CFTypeRef);
        cf_dict_i64(details, "Watts")
    }
}

// ─── DNS — SystemConfiguration dynamic store ─────────────────────────────────

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    pub fn CFArrayGetTypeID() -> usize;
    pub fn CFArrayGetCount(array: CFArrayRef) -> isize;
    pub fn CFArrayGetValueAtIndex(array: CFArrayRef, index: isize) -> *const c_void;
    pub fn CFDictionaryCreateMutableCopy(
        alloc: CFAllocatorRef,
        capacity: isize,
        the_dict: CFDictionaryRef,
    ) -> CFMutableDictionaryRef;
}

/// Opaque `CFArrayRef`.
pub type CFArrayRef = *const c_void;

#[link(name = "SystemConfiguration", kind = "framework")]
extern "C" {
    fn SCDynamicStoreCreate(
        allocator: CFAllocatorRef,
        name: CFStringRef,
        callout: *const c_void,
        context: *const c_void,
    ) -> *const c_void;
    fn SCDynamicStoreCopyValue(store: *const c_void, key: CFStringRef) -> CFTypeRef;
}

/// The DNS configuration belonging to one network service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScDnsConfig {
    /// Nameserver addresses, in configd's own order.
    pub servers: Vec<String>,
    /// Search domain list, if the service defines one.
    pub search: Vec<String>,
    /// The service's own domain name.
    pub domain: Option<String>,
}

/// Read the **default route's own** DNS configuration from the dynamic store.
///
/// **This is the whole point of the module: `/etc/resolv.conf` on macOS is not this.**
/// That file is configd's legacy compatibility view and mirrors
/// `State:/Network/Global/DNS`, the *merged* resolver — which on a machine with a
/// split-tunnel VPN names the VPN's server and domain even though the VPN is not the
/// default route. Measured on a host whose default route is `en9`:
///
/// | source | servers | domain |
/// |---|---|---|
/// | `State:/Network/Global/DNS` (≡ resolv.conf) | `100.101.255.254` (VPN) | search `netbird.cloud, lan` |
/// | the primary service (`en9`) | `10.10.1.1` | `lan` |
///
/// So this resolves `State:/Network/Global/IPv4` → `PrimaryService`, then reads that
/// service's own `.../DNS` dictionary. `State:` is consulted before `Setup:` because the
/// former carries what DHCP actually supplied while the latter holds only manual
/// overrides (measured: `Setup:` is null on a DHCP service).
///
/// Returns `None` when there is no default route at all — an offline machine — so the
/// caller can fall back to `resolv.conf` rather than reporting nothing.
pub fn get_primary_service_dns() -> Option<ScDnsConfig> {
    unsafe {
        let name = with_cfstring_owned("retch");
        let store = SCDynamicStoreCreate(
            kCFAllocatorDefault,
            name.0 as CFStringRef,
            ptr::null(),
            ptr::null(),
        );
        drop(name);
        if store.is_null() {
            return None;
        }
        let _store = OwnedCF(store);

        let service = {
            let global = copy_store_value(store, "State:/Network/Global/IPv4")?;
            cf_dict_string(global.0 as CFDictionaryRef, "PrimaryService")?
        };

        // `State:` first: it is what DHCP supplied. `Setup:` holds manual overrides only.
        for prefix in ["State:", "Setup:"] {
            let key = format!("{prefix}/Network/Service/{service}/DNS");
            let Some(dns) = copy_store_value(store, &key) else {
                continue;
            };
            let dict = dns.0 as CFDictionaryRef;
            let config = ScDnsConfig {
                servers: cf_dict_string_array(dict, "ServerAddresses"),
                search: cf_dict_string_array(dict, "SearchDomains"),
                domain: cf_dict_string(dict, "DomainName"),
            };
            if !config.servers.is_empty() || !config.search.is_empty() || config.domain.is_some() {
                return Some(config);
            }
        }
        // A resolvable primary service with no DNS of its own is a real state, and it is
        // reported as such (an empty config) rather than by falling back to the merged
        // view — falling back is exactly what would resurrect the VPN's values. Same call
        // as the Linux `DefaultRouteDomain::Managed(None)` case in v0.6.11.
        Some(ScDnsConfig::default())
    }
}

/// `SCDynamicStoreCopyValue` wrapped so the result is released on every path.
unsafe fn copy_store_value(store: *const c_void, key: &str) -> Option<OwnedCF> {
    let value = with_cfstring(key, |k| SCDynamicStoreCopyValue(store, k));
    (!value.is_null()).then_some(OwnedCF(value))
}

/// Build a CFString the caller owns, for the cases where a borrow will not do.
unsafe fn with_cfstring_owned(s: &str) -> OwnedCF {
    let cs = CString::new(s).unwrap_or_default();
    OwnedCF(
        CFStringCreateWithCString(kCFAllocatorDefault, cs.as_ptr(), kCFStringEncodingUTF8)
            as CFTypeRef,
    )
}

/// Read a string out of a CFDictionary.
unsafe fn cf_dict_string(dict: CFDictionaryRef, key: &str) -> Option<String> {
    if dict.is_null() {
        return None;
    }
    let value = with_cfstring(key, |k| CFDictionaryGetValue(dict, k));
    if value.is_null() || CFGetTypeID(value) != CFStringGetTypeID() {
        return None;
    }
    cf_string_to_rust(value as CFStringRef).filter(|s| !s.trim().is_empty())
}

/// Read an array of strings out of a CFDictionary, skipping non-string members.
unsafe fn cf_dict_string_array(dict: CFDictionaryRef, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    if dict.is_null() {
        return out;
    }
    let value = with_cfstring(key, |k| CFDictionaryGetValue(dict, k));
    if value.is_null() || CFGetTypeID(value) != CFArrayGetTypeID() {
        return out;
    }
    let array = value as CFArrayRef;
    for i in 0..CFArrayGetCount(array) {
        let item = CFArrayGetValueAtIndex(array, i);
        if !item.is_null() && CFGetTypeID(item) == CFStringGetTypeID() {
            if let Some(s) = cf_string_to_rust(item as CFStringRef) {
                let s = s.trim().to_string();
                if !s.is_empty() {
                    out.push(s);
                }
            }
        }
    }
    out
}

// ─── CoreAudio ───────────────────────────────────────────────────────────────

#[repr(C)]
struct AudioObjectPropertyAddress {
    selector: u32,
    scope: u32,
    element: u32,
}

// AudioObject constants (4-char codes as big-endian u32)
const K_AUDIO_OBJECT_SYSTEM_OBJECT: u32 = 1;
const K_AUDIO_HARDWARE_PROPERTY_DEVICES: u32 = 0x6465_7623; // 'dev#'
const K_AUDIO_HARDWARE_PROPERTY_DEFAULT_OUTPUT_DEVICE: u32 = 0x644f_7574; // 'dOut'
const K_AUDIO_DEVICE_PROPERTY_STREAMS: u32 = 0x7374_6d23; // 'stm#'
const K_AUDIO_DEVICE_PROPERTY_VOLUME_SCALAR: u32 = 0x766f_6c6d; // 'volm'
const K_AUDIO_HARDWARE_SERVICE_DEVICE_PROPERTY_VIRTUAL_MAIN_VOLUME: u32 = 0x766d_7663; // 'vmvc'
const K_AUDIO_OBJECT_PROPERTY_NAME: u32 = 0x6c6e_616d; // 'lnam'
const K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL: u32 = 0x676c_6f62; // 'glob'
const K_AUDIO_OBJECT_PROPERTY_SCOPE_OUTPUT: u32 = 0x6f75_7470; // 'outp'
const K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN: u32 = 0;

#[link(name = "CoreAudio", kind = "framework")]
extern "C" {
    fn AudioObjectGetPropertyDataSize(
        object_id: u32,
        address: *const AudioObjectPropertyAddress,
        qualifier_data_size: u32,
        qualifier_data: *const c_void,
        out_data_size: *mut u32,
    ) -> i32;

    fn AudioObjectGetPropertyData(
        object_id: u32,
        address: *const AudioObjectPropertyAddress,
        qualifier_data_size: u32,
        qualifier_data: *const c_void,
        io_data_size: *mut u32,
        out_data: *mut c_void,
    ) -> i32;
}

/// Read the scalar output volume (`0.0..=1.0`) for a CoreAudio output device, rounded to an
/// integer percentage (`0..=100`).
unsafe fn get_audio_device_volume_pct(device_id: u32) -> Option<u32> {
    for (selector, element) in [
        (
            K_AUDIO_HARDWARE_SERVICE_DEVICE_PROPERTY_VIRTUAL_MAIN_VOLUME,
            0,
        ),
        (K_AUDIO_DEVICE_PROPERTY_VOLUME_SCALAR, 0),
        (K_AUDIO_DEVICE_PROPERTY_VOLUME_SCALAR, 1),
        (K_AUDIO_DEVICE_PROPERTY_VOLUME_SCALAR, 2),
    ] {
        let addr = AudioObjectPropertyAddress {
            selector,
            scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_OUTPUT,
            element,
        };
        let mut vol: f32 = 0.0;
        let mut size = std::mem::size_of::<f32>() as u32;
        if AudioObjectGetPropertyData(
            device_id,
            &addr,
            0,
            ptr::null(),
            &mut size,
            &mut vol as *mut f32 as *mut c_void,
        ) == 0
            && (0.0..=1.0).contains(&vol)
        {
            return Some((vol * 100.0).round() as u32);
        }
    }
    None
}

/// Enumerate CoreAudio output device names, excluding input-only microphones, and place the
/// active default output device first with its volume percentage (e.g.
/// `"Realtek USB2.0 Audio (25%) *"`).
pub fn get_audio_device_names() -> Vec<String> {
    let mut names = Vec::new();
    unsafe {
        let devices_addr = AudioObjectPropertyAddress {
            selector: K_AUDIO_HARDWARE_PROPERTY_DEVICES,
            scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };

        let mut data_size: u32 = 0;
        if AudioObjectGetPropertyDataSize(
            K_AUDIO_OBJECT_SYSTEM_OBJECT,
            &devices_addr,
            0,
            ptr::null(),
            &mut data_size,
        ) != 0
            || data_size == 0
        {
            return names;
        }

        let count = (data_size / 4) as usize; // AudioDeviceID is u32
        let mut device_ids = vec![0u32; count];
        if AudioObjectGetPropertyData(
            K_AUDIO_OBJECT_SYSTEM_OBJECT,
            &devices_addr,
            0,
            ptr::null(),
            &mut data_size,
            device_ids.as_mut_ptr() as *mut c_void,
        ) != 0
        {
            return names;
        }

        // Query the active default output device ID (`'dOut'`).
        let default_out_addr = AudioObjectPropertyAddress {
            selector: K_AUDIO_HARDWARE_PROPERTY_DEFAULT_OUTPUT_DEVICE,
            scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };
        let mut default_out_id: u32 = 0;
        let mut out_id_size = std::mem::size_of::<u32>() as u32;
        let _ = AudioObjectGetPropertyData(
            K_AUDIO_OBJECT_SYSTEM_OBJECT,
            &default_out_addr,
            0,
            ptr::null(),
            &mut out_id_size,
            &mut default_out_id as *mut u32 as *mut c_void,
        );

        let name_addr = AudioObjectPropertyAddress {
            selector: K_AUDIO_OBJECT_PROPERTY_NAME,
            scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_GLOBAL,
            element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };
        let out_streams_addr = AudioObjectPropertyAddress {
            selector: K_AUDIO_DEVICE_PROPERTY_STREAMS,
            scope: K_AUDIO_OBJECT_PROPERTY_SCOPE_OUTPUT,
            element: K_AUDIO_OBJECT_PROPERTY_ELEMENT_MAIN,
        };

        let mut default_entry: Option<String> = None;

        for &device_id in &device_ids {
            // Skip input-only devices (microphones, webcam mics) that have 0 output streams.
            let mut stream_size: u32 = 0;
            if AudioObjectGetPropertyDataSize(
                device_id,
                &out_streams_addr,
                0,
                ptr::null(),
                &mut stream_size,
            ) == 0
                && stream_size == 0
                && device_id != default_out_id
            {
                continue;
            }

            let mut name_ref: CFStringRef = ptr::null();
            let mut name_size = std::mem::size_of::<CFStringRef>() as u32;
            if AudioObjectGetPropertyData(
                device_id,
                &name_addr,
                0,
                ptr::null(),
                &mut name_size,
                &mut name_ref as *mut CFStringRef as *mut c_void,
            ) == 0
                && !name_ref.is_null()
            {
                if let Some(name) = cf_string_to_rust(name_ref) {
                    if !name.is_empty() {
                        if device_id == default_out_id && default_out_id != 0 {
                            let formatted = match get_audio_device_volume_pct(device_id) {
                                Some(pct) => format!("{name} ({pct}%) *"),
                                None => format!("{name} *"),
                            };
                            default_entry = Some(formatted);
                        } else if !names.contains(&name) {
                            names.push(name);
                        }
                    }
                }
                CFRelease(name_ref as CFTypeRef);
            }
        }

        if let Some(def) = default_entry {
            names.insert(0, def);
        }
    }
    names
}

// ─── CoreGraphics & IOMobileFramebuffer — Displays & Brightness ───────────────

#[repr(C)]
#[derive(Clone, Copy)]
struct CGSize {
    width: f64,
    height: f64,
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut u32,
        display_count: *mut u32,
    ) -> i32;
    fn CGGetOnlineDisplayList(
        max_displays: u32,
        online_displays: *mut u32,
        display_count: *mut u32,
    ) -> i32;
    fn CGDisplayPixelsWide(display: u32) -> usize;
    fn CGDisplayPixelsHigh(display: u32) -> usize;
    fn CGDisplayCopyDisplayMode(display: u32) -> *mut c_void;
    fn CGDisplayModeGetWidth(mode: *mut c_void) -> usize;
    fn CGDisplayModeGetHeight(mode: *mut c_void) -> usize;
    fn CGDisplayModeGetPixelWidth(mode: *mut c_void) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: *mut c_void) -> usize;
    fn CGDisplayModeGetRefreshRate(mode: *mut c_void) -> f64;
    fn CGDisplayModeRelease(mode: *mut c_void);
    fn CGDisplayVendorNumber(display: u32) -> u32;
    fn CGDisplayModelNumber(display: u32) -> u32;
    fn CGDisplaySerialNumber(display: u32) -> u32;
    fn CGDisplayIsBuiltin(display: u32) -> i32;
    fn CGDisplayIsMain(display: u32) -> i32;
    fn CGDisplayScreenSize(display: u32) -> CGSize;
}

/// Query CoreGraphics display IDs, preferring active displays and falling back to online
/// displays (e.g. when panels are asleep).
unsafe fn query_cg_display_ids() -> Vec<u32> {
    // SAFETY: CoreGraphics writes the count into `count` when the output slice is null, and
    // populates at most `count` elements on the second call.
    let mut count: u32 = 0;
    if CGGetActiveDisplayList(0, ptr::null_mut(), &mut count) == 0 && count > 0 {
        let mut ids = vec![0u32; count as usize];
        if CGGetActiveDisplayList(count, ids.as_mut_ptr(), &mut count) == 0 {
            ids.truncate(count as usize);
            if !ids.is_empty() {
                return ids;
            }
        }
    }

    count = 0;
    if CGGetOnlineDisplayList(0, ptr::null_mut(), &mut count) == 0 && count > 0 {
        let mut ids = vec![0u32; count as usize];
        if CGGetOnlineDisplayList(count, ids.as_mut_ptr(), &mut count) == 0 {
            ids.truncate(count as usize);
            if !ids.is_empty() {
                return ids;
            }
        }
    }

    Vec::new()
}

/// Return `true` when `IOPMrootDomain` reports `AppleClamshellState = true` (lid closed).
unsafe fn is_apple_clamshell_closed() -> bool {
    let cls = CString::new("IOPMrootDomain").unwrap();
    let matching = IOServiceMatching(cls.as_ptr());
    if matching.is_null() {
        return false;
    }
    // SAFETY: `IOServiceGetMatchingService` consumes `matching`; a non-null service handle is
    // released with `IOObjectRelease` after reading the boolean property.
    let service = IOServiceGetMatchingService(IOKIT_MAIN_PORT, matching as CFDictionaryRef);
    if service == MACH_PORT_NULL {
        return false;
    }
    let closed = iokit_property_as_bool(service, "AppleClamshellState").unwrap_or(false);
    IOObjectRelease(service);
    closed
}

/// Convert `IOMFBDisplayRefresh`'s Q32.32 `displayMinRefreshInterval` into a rounded Hz value.
fn parse_iomfb_q32_refresh_hz(min_interval_q32: u64) -> f64 {
    if min_interval_q32 == 0 {
        return 0.0;
    }
    let hz = (4_294_967_296.0 / min_interval_q32 as f64).round();
    if (20.0..=500.0).contains(&hz) {
        hz
    } else {
        0.0
    }
}

/// Display metadata read from an `IOMobileFramebuffer` service in IOKit on Apple Silicon.
#[derive(Debug, Clone, Default)]
struct IoMfbDisplay {
    product_name: Option<String>,
    product_id: Option<u32>,
    serial_number: Option<u32>,
    width: Option<usize>,
    height: Option<usize>,
    diagonal_in: Option<u32>,
    refresh_hz: f64,
    has_edid_attrs: bool,
    external: bool,
    hdr: bool,
    brightness_cur: Option<u64>,
    brightness_max: Option<u64>,
}

/// Read a boolean out of a `CFDictionary` by string key.
unsafe fn cf_dict_bool(dict: CFDictionaryRef, key: &str) -> Option<bool> {
    if dict.is_null() {
        return None;
    }
    let val = with_cfstring(key, |k| CFDictionaryGetValue(dict, k));
    if val.is_null() {
        return None;
    }
    let tid = CFGetTypeID(val);
    if tid == CFBooleanGetTypeID() {
        Some(CFBooleanGetValue(val as CFBooleanRef))
    } else if tid == CFNumberGetTypeID() {
        let mut n: i64 = 0;
        CFNumberGetValue(
            val as CFNumberRef,
            kCFNumberSInt64Type,
            &mut n as *mut i64 as *mut c_void,
        )
        .then_some(n != 0)
    } else {
        None
    }
}

/// Enumerate `IOMobileFramebuffer` IOKit services to retrieve product names, HDR support,
/// and framebuffer brightness levels on Apple Silicon Macs (where `IODisplayConnect` does
/// not exist).
unsafe fn enumerate_iomfb_displays() -> Vec<IoMfbDisplay> {
    let mut out = Vec::new();
    let cls = CString::new("IOMobileFramebuffer").unwrap();
    let matching = IOServiceMatching(cls.as_ptr());
    if matching.is_null() {
        return out;
    }
    let mut iter: IOIterator = MACH_PORT_NULL;
    if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter) != 0 {
        return out;
    }
    loop {
        let service = IOIteratorNext(iter);
        if service == MACH_PORT_NULL {
            break;
        }
        let external = iokit_property_as_bool(service, "external").unwrap_or(false);
        let width = iokit_property_as_u64(service, "DisplayWidth")
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&v| v > 0);
        let height = iokit_property_as_u64(service, "DisplayHeight")
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&v| v > 0);
        let brightness_cur = iokit_property_as_u64(service, "IOMFBBrightnessLevel");
        let brightness_max = iokit_property_as_u64(service, "BLNitsCap");
        let mut entry = IoMfbDisplay {
            width,
            height,
            external,
            brightness_cur,
            brightness_max,
            ..Default::default()
        };

        let attrs = with_cfstring("DisplayAttributes", |k| {
            IORegistryEntryCreateCFProperty(service, k, kCFAllocatorDefault, 0)
        });
        if !attrs.is_null() {
            let _owned = OwnedCF(attrs);
            if CFGetTypeID(attrs) == CFDictionaryGetTypeID() {
                let dict = attrs as CFDictionaryRef;
                entry.hdr = cf_dict_bool(dict, "SupportsHDRStaticMetadataType1") == Some(true)
                    || cf_dict_bool(dict, "SupportsPQEOTF") == Some(true)
                    || cf_dict_bool(dict, "SupportsHLGEOTF") == Some(true);

                if let (Some(h_cm), Some(v_cm)) = (
                    cf_dict_u64(dict, "MaxHorizontalImageSize"),
                    cf_dict_u64(dict, "MaxVerticalImageSize"),
                ) {
                    if h_cm > 0 && v_cm > 0 {
                        if let (Ok(w_mm), Ok(h_mm)) = (
                            u32::try_from(h_cm.saturating_mul(10)),
                            u32::try_from(v_cm.saturating_mul(10)),
                        ) {
                            entry.diagonal_in = crate::display::diagonal_inches_from_mm(w_mm, h_mm);
                        }
                    }
                }
                if let Some(hz) = cf_dict_u64(dict, "MaximumRefreshRate") {
                    if (20..=500).contains(&hz) {
                        entry.refresh_hz = hz as f64;
                    }
                }

                let prod = with_cfstring("ProductAttributes", |k| CFDictionaryGetValue(dict, k));
                if !prod.is_null() && CFGetTypeID(prod) == CFDictionaryGetTypeID() {
                    let pdict = prod as CFDictionaryRef;
                    entry.product_name = cf_dict_string(pdict, "ProductName");
                    entry.product_id = cf_dict_u64(pdict, "ProductID").map(|v| v as u32);
                    entry.serial_number = cf_dict_u64(pdict, "SerialNumber").map(|v| v as u32);
                }

                entry.has_edid_attrs = entry.product_name.is_some()
                    || entry.product_id.is_some()
                    || entry.diagonal_in.is_some()
                    || entry.refresh_hz > 0.0;
            }
        }
        if entry.refresh_hz == 0.0 {
            let refresh_ref = with_cfstring("IOMFBDisplayRefresh", |k| {
                IORegistryEntryCreateCFProperty(service, k, kCFAllocatorDefault, 0)
            });
            if !refresh_ref.is_null() {
                let _owned = OwnedCF(refresh_ref);
                if CFGetTypeID(refresh_ref) == CFDictionaryGetTypeID() {
                    if let Some(interval) =
                        cf_dict_u64(refresh_ref as CFDictionaryRef, "displayMinRefreshInterval")
                    {
                        entry.refresh_hz = parse_iomfb_q32_refresh_hz(interval);
                    }
                }
            }
        }
        IOObjectRelease(service);
        out.push(entry);
    }
    IOObjectRelease(iter);
    out
}

/// Format a macOS display entry with physical pixel dimensions, optional integer/fractional
/// UI scale factor (`@ 2x`), diagonal screen size in inches (`in 32"`), refresh rate,
/// `[Built-in]` / `[External]` + `HDR` tags, and primary display marker `*`.
#[allow(clippy::too_many_arguments)]
pub fn format_macos_display(
    name: &str,
    px_w: usize,
    px_h: usize,
    ui_w: usize,
    ui_h: usize,
    diagonal_in: Option<u32>,
    refresh_hz: f64,
    builtin: bool,
    hdr: bool,
    is_main: bool,
    multi_display: bool,
) -> String {
    let scale_str = if ui_w > 0 && px_w > ui_w {
        let ratio = px_w as f64 / ui_w as f64;
        if (ratio - ratio.round()).abs() < 0.05 {
            format!(" @ {}x", ratio.round() as u32)
        } else {
            let _ = ui_h;
            format!(" @ {ratio:.2}x")
        }
    } else {
        String::new()
    };

    let size_str = match diagonal_in.filter(|&d| (5..=120).contains(&d)) {
        Some(d) => format!(" in {d}\""),
        None => String::new(),
    };

    let rr_str = if refresh_hz > 0.0 {
        let rr = crate::display::format_refresh_rate(refresh_hz);
        if !scale_str.is_empty() || !size_str.is_empty() {
            format!(", {rr}Hz")
        } else {
            format!(" @ {rr}Hz")
        }
    } else {
        String::new()
    };

    let loc = if builtin { "Built-in" } else { "External" };
    let tags = if hdr {
        format!("[{loc}, HDR]")
    } else {
        format!("[{loc}]")
    };

    let main_suffix = if is_main && multi_display { " *" } else { "" };

    format!("{name} ({px_w}x{px_h}{scale_str}{size_str}{rr_str}) {tags}{main_suffix}")
}

/// Try to find a display name via IODisplayConnect by matching vendor+model numbers (Intel Macs).
unsafe fn iokit_display_name(vendor: u32, model: u32) -> Option<String> {
    let matching_name = CString::new("IODisplayConnect").unwrap();
    let matching = IOServiceMatching(matching_name.as_ptr());
    if matching.is_null() {
        return None;
    }
    let mut iter: IOIterator = MACH_PORT_NULL;
    if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter) != 0 {
        return None;
    }
    let mut result = None;
    loop {
        let service = IOIteratorNext(iter);
        if service == MACH_PORT_NULL {
            break;
        }
        let v = iokit_property_as_u64(service, "DisplayVendorID").unwrap_or(0) as u32;
        let m = iokit_property_as_u64(service, "DisplayProductID").unwrap_or(0) as u32;
        if v == vendor && m == model {
            result = iokit_property_as_string(service, "DisplayProductName");
            IOObjectRelease(service);
            break;
        }
        IOObjectRelease(service);
    }
    IOObjectRelease(iter);
    result
}

/// Format fallback display entries purely from `IOMobileFramebuffer` metadata when
/// CoreGraphics has no active or online displays (e.g. asleep or non-Aqua SSH sessions).
///
/// Omits disconnected external controllers lacking EDID attributes, omits the built-in panel
/// when the lid is closed with an external display connected, and avoids inventing UI scale
/// factors or primary `*` markers without WindowServer.
fn format_iomfb_fallback_displays(
    mfb_list: &[IoMfbDisplay],
    clamshell_closed: bool,
) -> Vec<String> {
    let has_connected_external = mfb_list
        .iter()
        .any(|m| m.external && m.has_edid_attrs && m.width.is_some() && m.height.is_some());
    let mut out = Vec::new();
    for m in mfb_list {
        let (Some(w), Some(h)) = (m.width, m.height) else {
            continue;
        };
        if w == 0 || h == 0 {
            continue;
        }
        if m.external && !m.has_edid_attrs {
            continue;
        }
        if !m.external && clamshell_closed && has_connected_external {
            continue;
        }
        let name = m.product_name.clone().unwrap_or_else(|| {
            if !m.external {
                "Color LCD".to_string()
            } else {
                format!("Display {}", out.len() + 1)
            }
        });
        out.push(format_macos_display(
            &name,
            w,
            h,
            w,
            h,
            m.diagonal_in,
            m.refresh_hz,
            !m.external,
            m.hdr,
            false,
            false,
        ));
    }
    out
}

/// Return human-readable display descriptions on macOS, combining CoreGraphics mode metrics
/// with `IOMobileFramebuffer` (Apple Silicon) or `IODisplayConnect` (Intel) attributes, and
/// falling back directly to `IOMobileFramebuffer` when CoreGraphics reports no displays.
pub fn get_displays() -> Vec<String> {
    let mut out = Vec::new();
    // SAFETY: CoreGraphics and IOKit helpers validate null/zero returns and release owned CF and
    // IOKit handles before returning.
    unsafe {
        let ids = query_cg_display_ids();
        let mut mfb_list = enumerate_iomfb_displays();

        if !ids.is_empty() {
            let multi = ids.len() > 1;
            for (i, &id) in ids.iter().enumerate() {
                let fallback_w = CGDisplayPixelsWide(id);
                let fallback_h = CGDisplayPixelsHigh(id);
                let mode = CGDisplayCopyDisplayMode(id);
                let (px_w, px_h, ui_w, ui_h, refresh) = if mode.is_null() {
                    (fallback_w, fallback_h, fallback_w, fallback_h, 0.0)
                } else {
                    let pw = CGDisplayModeGetPixelWidth(mode);
                    let ph = CGDisplayModeGetPixelHeight(mode);
                    let uw = CGDisplayModeGetWidth(mode);
                    let uh = CGDisplayModeGetHeight(mode);
                    let r = CGDisplayModeGetRefreshRate(mode);
                    CGDisplayModeRelease(mode);
                    (
                        if pw > 0 { pw } else { fallback_w },
                        if ph > 0 { ph } else { fallback_h },
                        if uw > 0 { uw } else { fallback_w },
                        if uh > 0 { uh } else { fallback_h },
                        r,
                    )
                };
                if px_w == 0 || px_h == 0 {
                    continue;
                }

                let vendor = CGDisplayVendorNumber(id);
                let model = CGDisplayModelNumber(id);
                let serial = CGDisplaySerialNumber(id);
                let builtin = CGDisplayIsBuiltin(id) != 0;
                let is_main = CGDisplayIsMain(id) != 0;
                let size_mm = CGDisplayScreenSize(id);
                let diagonal_in = if size_mm.width > 0.0 && size_mm.height > 0.0 {
                    Some((size_mm.width.hypot(size_mm.height) / 25.4).round() as u32)
                } else {
                    None
                };

                // Match against IOMobileFramebuffer entries by (serial, product_id, external).
                let mfb_idx = mfb_list
                    .iter()
                    .position(|m| {
                        m.external == !builtin && serial != 0 && m.serial_number == Some(serial)
                    })
                    .or_else(|| {
                        mfb_list.iter().position(|m| {
                            m.external == !builtin && model != 0 && m.product_id == Some(model)
                        })
                    })
                    .or_else(|| mfb_list.iter().position(|m| m.external == !builtin));

                let mfb = mfb_idx.map(|idx| mfb_list.remove(idx));
                let diagonal_in = diagonal_in.or_else(|| mfb.as_ref().and_then(|m| m.diagonal_in));
                let refresh = if refresh > 0.0 {
                    refresh
                } else {
                    mfb.as_ref().map_or(0.0, |m| m.refresh_hz)
                };
                let hdr = mfb.as_ref().is_some_and(|m| m.hdr);
                let name = mfb
                    .and_then(|m| m.product_name)
                    .or_else(|| iokit_display_name(vendor, model))
                    .unwrap_or_else(|| {
                        if builtin {
                            "Color LCD".to_string()
                        } else {
                            format!("Display {}", i + 1)
                        }
                    });

                out.push(format_macos_display(
                    &name,
                    px_w,
                    px_h,
                    ui_w,
                    ui_h,
                    diagonal_in,
                    refresh,
                    builtin,
                    hdr,
                    is_main,
                    multi,
                ));
            }
        }

        if out.is_empty() {
            let clamshell_closed = is_apple_clamshell_closed();
            if ids.is_empty() {
                return format_iomfb_fallback_displays(&mfb_list, clamshell_closed);
            }
            let fresh_mfb = enumerate_iomfb_displays();
            return format_iomfb_fallback_displays(&fresh_mfb, clamshell_closed);
        }
    }
    out
}

/// Detect display brightness on macOS, accounting for clamshell mode (lid closed with only
/// external displays active).
///
/// - When an active built-in display is present in CoreGraphics (or lid is open when
///   CoreGraphics returns no displays), reads `AppleARMBacklight` (`(value, min, max)`).
/// - When no built-in display is active (e.g. a MacBook in clamshell mode or a desktop Mac),
///   `AppleARMBacklight` still exists in IOKit with a stale slider reading (e.g. `50%`) for
///   the sleeping internal panel; instead, reads `IOMobileFramebuffer`'s
///   `IOMFBBrightnessLevel` / `BLNitsCap` for the active external display.
pub fn get_macos_brightness() -> Option<String> {
    // SAFETY: CoreGraphics and IOKit helpers validate return codes and release owned handles.
    unsafe {
        let ids = query_cg_display_ids();
        let any_builtin_active = if !ids.is_empty() {
            ids.iter().any(|&id| CGDisplayIsBuiltin(id) != 0)
        } else {
            !is_apple_clamshell_closed()
        };

        if any_builtin_active {
            if let Some((value, min, max)) = get_backlight_brightness() {
                let span = max.checked_sub(min)?;
                let level = value.checked_sub(min)?;
                if span > 0 && level >= 0 {
                    let pct = (level as f64 / span as f64 * 100.0).round() as u64;
                    return Some(format!("{pct}%"));
                }
            }
        }

        // Clamshell mode or external-only display: inspect active IOMobileFramebuffer nodes.
        for mfb in enumerate_iomfb_displays() {
            if mfb.external != !any_builtin_active {
                continue;
            }
            if let (Some(cur), Some(max)) = (mfb.brightness_cur, mfb.brightness_max) {
                if max > 0 && cur > 0 {
                    let pct = ((cur as f64 / max as f64) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u64;
                    let loc = if mfb.external { "External" } else { "Built-in" };
                    return match mfb.product_name {
                        Some(name) => Some(format!("{pct}% ({name}) [{loc}]")),
                        None => Some(format!("{pct}% [{loc}]")),
                    };
                }
            }
        }
        None
    }
}

// ─── IOKit — USB Cameras ──────────────────────────────────────────────────────

const USB_VIDEO_CLASS: u64 = 0x0E; // bInterfaceClass for UVC webcams

/// Enumerate USB cameras by finding IOUSBDevice children with bInterfaceClass = 0x0E.
pub fn get_usb_cameras() -> Vec<String> {
    let mut cameras = Vec::new();
    unsafe {
        let usb_name = CString::new("IOUSBDevice").unwrap();
        let matching = IOServiceMatching(usb_name.as_ptr());
        if matching.is_null() {
            return cameras;
        }
        let mut iter: IOIterator = MACH_PORT_NULL;
        if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter)
            != 0
        {
            return cameras;
        }
        loop {
            let service = IOIteratorNext(iter);
            if service == MACH_PORT_NULL {
                break;
            }

            // Check if any child interface has bInterfaceClass == 0x0E (Video)
            let has_video = has_video_interface(service);
            if has_video {
                // Prefer "USB Product Name", fall back to "idProduct" numeric
                if let Some(name) = iokit_property_as_string(service, "USB Product Name") {
                    if !name.is_empty() && !cameras.contains(&name) {
                        cameras.push(name);
                    }
                }
            }
            IOObjectRelease(service);
        }
        IOObjectRelease(iter);
    }
    cameras
}

unsafe fn has_video_interface(device: IOService) -> bool {
    let mut child_iter: IOIterator = MACH_PORT_NULL;
    let plane = b"IOService\0";
    if IORegistryEntryGetChildIterator(device, plane.as_ptr() as *const i8, &mut child_iter) != 0 {
        return false;
    }
    let mut found = false;
    loop {
        let child = IOIteratorNext(child_iter);
        if child == MACH_PORT_NULL {
            break;
        }
        if let Some(class) = iokit_property_as_u64(child, "bInterfaceClass") {
            if class == USB_VIDEO_CLASS {
                found = true;
                IOObjectRelease(child);
                break;
            }
        }
        IOObjectRelease(child);
    }
    IOObjectRelease(child_iter);
    found
}

// ─── IOKit — HID Gamepads ─────────────────────────────────────────────────────

/// Enumerate HID gamepads and joysticks (covers USB and Bluetooth).
/// Matches usage page 0x01 (Generic Desktop) with usages 0x04 (Joystick) and 0x05 (Gamepad).
pub fn get_hid_gamepads() -> Vec<String> {
    let mut gamepads = Vec::new();
    for usage in [0x04u32, 0x05u32] {
        // Enumerate separately for joystick and gamepad usages
        let mut found = unsafe { enumerate_hid_usage(0x01, usage) };
        for name in found.drain(..) {
            if !gamepads.contains(&name) {
                gamepads.push(name);
            }
        }
    }
    gamepads
}

unsafe fn enumerate_hid_usage(page: u32, usage: u32) -> Vec<String> {
    let mut results = Vec::new();

    let hid_name = CString::new("IOHIDDevice").unwrap();
    let matching = IOServiceMatching(hid_name.as_ptr());
    if matching.is_null() {
        return results;
    }

    // Add usage page and usage filters to the matching dict
    let page_key = CString::new("DeviceUsagePage").unwrap();
    let usage_key = CString::new("DeviceUsage").unwrap();
    let page_cf_key = CFStringCreateWithCString(
        kCFAllocatorDefault,
        page_key.as_ptr(),
        kCFStringEncodingUTF8,
    );
    let usage_cf_key = CFStringCreateWithCString(
        kCFAllocatorDefault,
        usage_key.as_ptr(),
        kCFStringEncodingUTF8,
    );
    let page_val = CFNumberCreate(
        kCFAllocatorDefault,
        kCFNumberSInt32Type,
        &(page as i32) as *const i32 as *const c_void,
    );
    let usage_val = CFNumberCreate(
        kCFAllocatorDefault,
        kCFNumberSInt32Type,
        &(usage as i32) as *const i32 as *const c_void,
    );

    CFDictionarySetValue(matching, page_cf_key as CFTypeRef, page_val as CFTypeRef);
    CFDictionarySetValue(matching, usage_cf_key as CFTypeRef, usage_val as CFTypeRef);

    // Release the key/value CF objects (dict has retained them)
    CFRelease(page_cf_key as CFTypeRef);
    CFRelease(usage_cf_key as CFTypeRef);
    CFRelease(page_val as CFTypeRef);
    CFRelease(usage_val as CFTypeRef);

    let mut iter: IOIterator = MACH_PORT_NULL;
    // matching dict is consumed by IOServiceGetMatchingServices
    if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter) != 0 {
        return results;
    }

    loop {
        let service = IOIteratorNext(iter);
        if service == MACH_PORT_NULL {
            break;
        }
        if let Some(name) = iokit_property_as_string(service, "Product") {
            if !name.is_empty() {
                results.push(name);
            }
        }
        IOObjectRelease(service);
    }
    IOObjectRelease(iter);
    results
}

// ─── IOKit & IOBluetooth — Bluetooth state & connected devices ───────────────

#[link(name = "IOBluetooth", kind = "framework")]
extern "C" {}

const NOTIFY_STATUS_OK: u32 = 0;

/// Reads a Darwin notification state word via `libSystem` (`notify_register_check` +
/// `notify_get_state`). Always cancels the token before returning. Note that an unposted key
/// returns `Some(0)`, so callers must treat `0` as unknown rather than boolean `false`.
fn read_darwin_notify_state(name: &std::ffi::CStr) -> Option<u64> {
    extern "C" {
        fn notify_register_check(name: *const std::ffi::c_char, out_token: *mut i32) -> u32;
        fn notify_get_state(token: i32, state64: *mut u64) -> u32;
        fn notify_cancel(token: i32) -> u32;
    }
    let mut token: i32 = 0;
    // SAFETY: `name` is a valid NUL-terminated C string and `token` is a valid out-pointer.
    if unsafe { notify_register_check(name.as_ptr(), &mut token) } != NOTIFY_STATUS_OK {
        return None;
    }
    let mut state: u64 = 0;
    // SAFETY: `token` was registered by `notify_register_check` above and `state` is valid.
    let rc = unsafe { notify_get_state(token, &mut state) };
    // SAFETY: `token` is a live notify token owned by this call and cancelled exactly once.
    unsafe {
        notify_cancel(token);
    }
    (rc == NOTIFY_STATUS_OK).then_some(state)
}

fn get_bluetooth_notify_power() -> Option<bool> {
    let state = read_darwin_notify_state(c"com.apple.bluetooth.state");
    let power = read_darwin_notify_state(c"com.apple.bluetooth.power");
    crate::bluetooth::parse_macos_bluetooth_notify_power(state, power)
}

/// Return `(power_on, chipset, connected_devices)` from `IOBluetoothHCIController`,
/// `IODeviceTree:/product` (`bluetooth-lea2` / `bluetooth-le`), and `IOBluetoothDevice`
/// (`pairedDevices`).
///
/// Checks IOKit's `BluetoothControllerPowerIsOn` first; on macOS 26 and later (where the service
/// carries only `BluetoothTransportConnected`), falls back to `libSystem`'s zero-subprocess,
/// zero-TCC `notify_get_state` (`com.apple.bluetooth.state` / `com.apple.bluetooth.power`).
/// Unknown is reported as `None` rather than folding into `false`.
pub fn get_bluetooth_state() -> Option<(Option<bool>, Option<String>, Vec<String>)> {
    unsafe {
        let svc_name = CString::new("IOBluetoothHCIController").unwrap();
        let matching = IOServiceMatching(svc_name.as_ptr());
        if matching.is_null() {
            return None;
        }
        let service = IOServiceGetMatchingService(IOKIT_MAIN_PORT, matching as CFDictionaryRef);
        if service == MACH_PORT_NULL {
            return None;
        }
        let power = iokit_property_as_bool(service, "BluetoothControllerPowerIsOn")
            .or_else(get_bluetooth_notify_power);
        let mut chipset = iokit_property_as_string(service, "HardwareTransportCurrentSetting")
            .or_else(|| iokit_property_as_string(service, "ProductName"))
            .or_else(|| iokit_property_as_string(service, "ChipsetString"));
        IOObjectRelease(service);

        if chipset.is_none() {
            let prod_path = b"IODeviceTree:/product\0";
            let prod = IORegistryEntryFromPath(IOKIT_MAIN_PORT, prod_path.as_ptr() as *const i8);
            if prod != MACH_PORT_NULL {
                if iokit_property_as_u64(prod, "bluetooth-lea2") == Some(1) {
                    chipset = Some("Bluetooth 5.2+".to_string());
                } else if iokit_property_as_u64(prod, "bluetooth-le") == Some(1) {
                    chipset = Some("Bluetooth 4.0+".to_string());
                }
                IOObjectRelease(prod);
            }
        }

        // Enumerate connected Bluetooth devices via `[IOBluetoothDevice pairedDevices]`.
        let mut connected = Vec::new();
        if power != Some(false) {
            let dev_cls = objc_getClass(c"IOBluetoothDevice".as_ptr());
            if !dev_cls.is_null() {
                let responds_sel = sel_registerName(c"respondsToSelector:".as_ptr());
                let paired_sel = sel_registerName(c"pairedDevices".as_ptr());
                if objc_msg_send_bool_sel(dev_cls, responds_sel, paired_sel) {
                    let devices_arr = objc_msg_send_id(dev_cls, paired_sel) as CFArrayRef;
                    if !devices_arr.is_null() {
                        let is_conn_sel = sel_registerName(c"isConnected".as_ptr());
                        let name_sel = sel_registerName(c"name".as_ptr());
                        let bat_sel = sel_registerName(c"batteryPercentSingle".as_ptr());
                        let count = CFArrayGetCount(devices_arr);
                        for i in 0..count {
                            let dev = CFArrayGetValueAtIndex(devices_arr, i) as *mut c_void;
                            if dev.is_null() {
                                continue;
                            }
                            if objc_msg_send_bool_sel(dev, responds_sel, is_conn_sel)
                                && objc_msg_send_bool(dev, is_conn_sel)
                                && objc_msg_send_bool_sel(dev, responds_sel, name_sel)
                            {
                                let name_ns = objc_msg_send_id(dev, name_sel) as CFStringRef;
                                if let Some(name) = cf_string_to_rust(name_ns) {
                                    // `batteryPercentSingle` is a private IOBluetoothDevice
                                    // selector; guard with `respondsToSelector:` so devices or OS
                                    // releases that lack it never raise
                                    // `NSInvalidArgumentException`.
                                    let bat = if objc_msg_send_bool_sel(dev, responds_sel, bat_sel)
                                    {
                                        objc_msg_send_u8(dev, bat_sel)
                                    } else {
                                        0
                                    };
                                    let entry = if (1..=100).contains(&bat) {
                                        format!("{name} ({bat}%)")
                                    } else {
                                        name
                                    };
                                    if !connected.contains(&entry) {
                                        connected.push(entry);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Some((power, chipset, connected))
    }
}

// ─── IOKit — Battery (AppleSmartBattery) ─────────────────────────────────────

/// Raw battery data read directly from the AppleSmartBattery IOKit service.
pub struct MacBatteryRaw {
    pub current_mah: Option<u64>,
    pub max_mah: Option<u64>,
    pub raw_max_mah: Option<u64>,
    pub design_mah: Option<u64>,
    pub is_charging: bool,
    pub fully_charged: bool,
    /// Whether a power adapter is connected; None if the property is absent.
    pub external_connected: Option<bool>,
    /// Minutes remaining; None if unknown (65535) or unavailable.
    pub time_remaining_mins: Option<u64>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    #[cfg(feature = "live")]
    pub voltage_mv: Option<u64>,
    #[cfg(feature = "live")]
    pub amperage_ma: Option<i64>,
    #[cfg(feature = "live")]
    pub cycle_count: Option<u32>,
}

/// Read battery data from the AppleSmartBattery IOKit service.
pub fn get_battery_raw() -> Option<MacBatteryRaw> {
    // SAFETY: `IOServiceGetMatchingService` consumes `matching`; `service` is released before return.
    unsafe {
        let svc_name = CString::new("AppleSmartBattery").unwrap();
        let matching = IOServiceMatching(svc_name.as_ptr());
        if matching.is_null() {
            return None;
        }
        let service = IOServiceGetMatchingService(IOKIT_MAIN_PORT, matching as CFDictionaryRef);
        if service == MACH_PORT_NULL {
            return None;
        }

        let current_mah = iokit_property_as_u64(service, "CurrentCapacity");
        let max_mah = iokit_property_as_u64(service, "MaxCapacity");
        let raw_max_mah = iokit_property_as_u64(service, "AppleRawMaxCapacity")
            .or_else(|| iokit_dict_property_u64(service, "BatteryData", "AppleRawMaxCapacity"))
            .or_else(|| iokit_dict_property_u64(service, "BatteryData", "FullChargeCapacity"));
        let design_mah = iokit_property_as_u64(service, "DesignCapacity")
            .or_else(|| iokit_dict_property_u64(service, "BatteryData", "DesignCapacity"));
        let is_charging = iokit_property_as_bool(service, "IsCharging").unwrap_or(false);
        let fully_charged = iokit_property_as_bool(service, "FullyCharged").unwrap_or(false);
        let external_connected = iokit_property_as_bool(service, "ExternalConnected");
        // 65535 means unknown/unlimited (AC connected with no estimate); filter it out.
        let time_remaining_mins =
            iokit_property_as_u64(service, "TimeRemaining").filter(|&m| m < 65535);
        let vendor = iokit_property_as_string(service, "Manufacturer");
        let model = iokit_property_as_string(service, "DeviceName");
        #[cfg(feature = "live")]
        let voltage_mv = iokit_property_as_u64(service, "Voltage")
            .or_else(|| iokit_property_as_u64(service, "AppleRawBatteryVoltage"));
        #[cfg(feature = "live")]
        let amperage_ma = iokit_property_as_i64(service, "InstantAmperage")
            .or_else(|| iokit_property_as_i64(service, "Amperage"));
        #[cfg(feature = "live")]
        let cycle_count =
            iokit_property_as_i64(service, "CycleCount").and_then(|v| u32::try_from(v).ok());

        IOObjectRelease(service);

        if current_mah.is_none() && max_mah.is_none() {
            return None;
        }

        Some(MacBatteryRaw {
            current_mah,
            max_mah,
            raw_max_mah,
            design_mah,
            is_charging,
            fully_charged,
            external_connected,
            time_remaining_mins,
            vendor,
            model,
            #[cfg(feature = "live")]
            voltage_mv,
            #[cfg(feature = "live")]
            amperage_ma,
            #[cfg(feature = "live")]
            cycle_count,
        })
    }
}

/// Reads `(logical_cpu_id, cluster_type)` entries from `IODeviceTree:/cpus` on Apple Silicon.
#[cfg(feature = "live")]
pub fn get_apple_silicon_cpu_clusters() -> Vec<(usize, String)> {
    let mut out = Vec::new();
    // SAFETY: Paths are NUL-terminated literals; every non-null registry entry and iterator
    // is released via `OwnedIOObject`.
    unsafe {
        let cpus = IORegistryEntryFromPath(IOKIT_MAIN_PORT, c"IODeviceTree:/cpus".as_ptr());
        if cpus == MACH_PORT_NULL {
            return out;
        }
        let _cpus_guard = OwnedIOObject(cpus);
        let mut iter: IOIterator = MACH_PORT_NULL;
        if IORegistryEntryGetChildIterator(cpus, c"IODeviceTree".as_ptr(), &mut iter) != 0
            || iter == MACH_PORT_NULL
        {
            return out;
        }
        let _iter_guard = OwnedIOObject(iter);
        loop {
            let child = IOIteratorNext(iter);
            if child == MACH_PORT_NULL {
                break;
            }
            let _child_guard = OwnedIOObject(child);
            // `logical-cpu-id` arrives as `CFNumber` on some macOS releases (where the signed
            // reader keeps `0` for cpu0) and as `CFData` (`OSData`) on others (where the u64
            // reader decodes little-endian bytes and also keeps `0`).
            if let (Some(id), Some(cluster)) = (
                iokit_property_as_i64(child, "logical-cpu-id")
                    .and_then(|v| usize::try_from(v).ok())
                    .or_else(|| {
                        iokit_property_as_u64(child, "logical-cpu-id")
                            .and_then(|v| usize::try_from(v).ok())
                    }),
                iokit_property_as_string(child, "cluster-type"),
            ) {
                out.push((id, cluster));
            }
        }
    }
    out
}

// ─── CoreFoundation — Preferences (theme, accent, cursor, fonts) ─────────────

/// Read the macOS appearance preference ("Dark" or nil for Light) from the global domain.
/// Equivalent to `defaults read -g AppleInterfaceStyle`.
pub fn get_macos_appearance() -> Option<String> {
    unsafe {
        with_cfstring("AppleInterfaceStyle", |key| {
            let val = CFPreferencesCopyValue(
                key,
                kCFPreferencesAnyApplication,
                kCFPreferencesCurrentUser,
                kCFPreferencesAnyHost,
            );
            if val.is_null() {
                return None;
            }
            let _owned = OwnedCF(val);
            if CFGetTypeID(val) == CFStringGetTypeID() {
                cf_string_to_rust(val as CFStringRef)
            } else {
                None
            }
        })
    }
}

/// Read the macOS window accent color (`AppleAccentColor`) from the global domain.
pub fn get_macos_accent_color() -> Option<i64> {
    unsafe {
        with_cfstring("AppleAccentColor", |key| {
            let val = CFPreferencesCopyValue(
                key,
                kCFPreferencesAnyApplication,
                kCFPreferencesCurrentUser,
                kCFPreferencesAnyHost,
            );
            if val.is_null() {
                return None;
            }
            let _owned = OwnedCF(val);
            if CFGetTypeID(val) == CFNumberGetTypeID() {
                let mut out: i64 = 0;
                CFNumberGetValue(
                    val as CFNumberRef,
                    kCFNumberSInt64Type,
                    &mut out as *mut i64 as *mut c_void,
                )
                .then_some(out)
            } else if CFGetTypeID(val) == CFStringGetTypeID() {
                cf_string_to_rust(val as CFStringRef)?
                    .trim()
                    .parse::<i64>()
                    .ok()
            } else {
                None
            }
        })
    }
}

/// Read a `f64` out of a `CFDictionary` by string key.
unsafe fn cf_dict_f64(dict: CFDictionaryRef, key: &str) -> Option<f64> {
    if dict.is_null() {
        return None;
    }
    let val = with_cfstring(key, |k| CFDictionaryGetValue(dict, k));
    if val.is_null() || CFGetTypeID(val) != CFNumberGetTypeID() {
        return None;
    }
    let mut out: f64 = 0.0;
    CFNumberGetValue(
        val as CFNumberRef,
        kCFNumberFloat64Type,
        &mut out as *mut f64 as *mut c_void,
    )
    .then_some(out)
}

/// Classify a normalized `(r, g, b)` color triple (`0.0..=1.0`) into a human-readable color
/// name or `#RRGGBB` hex string.
pub fn classify_cursor_rgb(r: f64, g: f64, b: f64) -> String {
    let ri = (r.clamp(0.0, 1.0) * 255.0).round() as u8;
    let gi = (g.clamp(0.0, 1.0) * 255.0).round() as u8;
    let bi = (b.clamp(0.0, 1.0) * 255.0).round() as u8;
    match (ri, gi, bi) {
        (0..=15, 0..=15, 0..=15) => "Black".to_string(),
        (240..=255, 240..=255, 240..=255) => "White".to_string(),
        _ => format!("#{ri:02X}{gi:02X}{bi:02X}"),
    }
}

/// Pure helper: format macOS cursor fill, outline, and size multiplier (`1.0` = `32px`).
pub fn format_macos_cursor(
    fill_rgb: Option<(f64, f64, f64)>,
    outline_rgb: Option<(f64, f64, f64)>,
    size_mult: Option<f64>,
) -> String {
    let fill = fill_rgb
        .map(|(r, g, b)| classify_cursor_rgb(r, g, b))
        .unwrap_or_else(|| "Black".to_string());
    let outline = outline_rgb
        .map(|(r, g, b)| classify_cursor_rgb(r, g, b))
        .unwrap_or_else(|| "White".to_string());
    let px = (size_mult.unwrap_or(1.0).clamp(0.5, 16.0) * 32.0).round() as u32;
    format!("Fill - {fill}, Outline - {outline} ({px}px)")
}

/// Read macOS cursor customization from `com.apple.universalaccess` preferences (`cursorFill`,
/// `cursorOutline`, `mouseDriverCursorSize`), defaulting to `Fill - Black, Outline - White (32px)`.
pub fn get_macos_cursor() -> String {
    unsafe {
        let domain = with_cfstring_owned("com.apple.universalaccess");
        let app_id = domain.0 as CFStringRef;

        let read_rgb = |key_name: &str| -> Option<(f64, f64, f64)> {
            with_cfstring(key_name, |k| {
                let val = CFPreferencesCopyValue(
                    k,
                    app_id,
                    kCFPreferencesCurrentUser,
                    kCFPreferencesAnyHost,
                );
                if val.is_null() {
                    return None;
                }
                let _owned = OwnedCF(val);
                if CFGetTypeID(val) != CFDictionaryGetTypeID() {
                    return None;
                }
                let d = val as CFDictionaryRef;
                Some((
                    cf_dict_f64(d, "red")?,
                    cf_dict_f64(d, "green")?,
                    cf_dict_f64(d, "blue")?,
                ))
            })
        };

        let size_mult = with_cfstring("mouseDriverCursorSize", |k| {
            let val =
                CFPreferencesCopyValue(k, app_id, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
            if val.is_null() {
                return None;
            }
            let _owned = OwnedCF(val);
            if CFGetTypeID(val) != CFNumberGetTypeID() {
                return None;
            }
            let mut out: f64 = 1.0;
            CFNumberGetValue(
                val as CFNumberRef,
                kCFNumberFloat64Type,
                &mut out as *mut f64 as *mut c_void,
            )
            .then_some(out)
        });

        format_macos_cursor(read_rgb("cursorFill"), read_rgb("cursorOutline"), size_mult)
    }
}

/// Pure helper: format the macOS system and user font family names.
pub fn format_macos_fonts(sys_font: Option<&str>, user_font: Option<&str>) -> String {
    let clean_sys = sys_font.map(str::trim).filter(|s| !s.is_empty());
    let clean_usr = user_font.map(str::trim).filter(|s| !s.is_empty());
    match (clean_sys, clean_usr) {
        (Some(s), Some(u)) => format!("{s} [System], {u} [User]"),
        (Some(s), None) => s.to_string(),
        (None, Some(u)) => u.to_string(),
        (None, None) => "San Francisco".to_string(),
    }
}

/// Query macOS system UI font and user font via `NSFont`.
pub fn get_macos_fonts() -> String {
    unsafe {
        let cls = objc_getClass(c"NSFont".as_ptr());
        if cls.is_null() {
            return "San Francisco".to_string();
        }
        let sys_sel = sel_registerName(c"systemFontOfSize:".as_ptr());
        let usr_sel = sel_registerName(c"userFontOfSize:".as_ptr());
        let fam_sel = sel_registerName(c"familyName".as_ptr());

        let sys_font_obj = objc_msg_send_id_f64(cls, sys_sel, 0.0);
        let sys_name = if !sys_font_obj.is_null() {
            cf_string_to_rust(objc_msg_send_id(sys_font_obj, fam_sel) as CFStringRef)
        } else {
            None
        };

        let usr_font_obj = objc_msg_send_id_f64(cls, usr_sel, 0.0);
        let usr_name = if !usr_font_obj.is_null() {
            cf_string_to_rust(objc_msg_send_id(usr_font_obj, fam_sel) as CFStringRef)
        } else {
            None
        };

        format_macos_fonts(sys_name.as_deref(), usr_name.as_deref())
    }
}

/// Resolve the executable path of a running process by PID via `proc_pidpath` (`libSystem`).
pub fn get_proc_pidpath(pid: i32) -> Option<String> {
    extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }
    if pid <= 0 {
        return None;
    }
    let mut buf = [0u8; 4096];
    // SAFETY: `buf` is a writable 4096-byte (`PROC_PIDPATHINFO_MAXSIZE`) buffer.
    let len = unsafe { proc_pidpath(pid, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    std::str::from_utf8(slice)
        .ok()
        .map(|s| s.trim_end_matches('\0').to_string())
        .filter(|s| !s.is_empty())
}

// ─── AppKit — Wallpaper ──────────────────────────────────────────────────────

#[link(name = "AppKit", kind = "framework")]
extern "C" {}

/// Read the current desktop wallpaper image path via NSWorkspace / AppKit.
pub fn get_macos_wallpaper() -> Option<String> {
    // SAFETY: Each selector is invoked through a non-variadic function pointer matching
    // its exact Objective-C signature (`id (*)(id, SEL)` or `id (*)(id, SEL, id)`).
    unsafe {
        let ws_cls = objc_getClass(CString::new("NSWorkspace").unwrap().as_ptr());
        let screen_cls = objc_getClass(CString::new("NSScreen").unwrap().as_ptr());
        if ws_cls.is_null() || screen_cls.is_null() {
            return None;
        }
        let shared_sel = sel_registerName(CString::new("sharedWorkspace").unwrap().as_ptr());
        let ws = objc_msg_send_id(ws_cls, shared_sel);
        if ws.is_null() {
            return None;
        }
        let main_sel = sel_registerName(CString::new("mainScreen").unwrap().as_ptr());
        let screen = objc_msg_send_id(screen_cls, main_sel);
        if screen.is_null() {
            return None;
        }
        let wp_sel = sel_registerName(CString::new("desktopImageURLForScreen:").unwrap().as_ptr());
        let url = objc_msg_send_id_id(ws, wp_sel, screen);
        if url.is_null() {
            return None;
        }
        let path_sel = sel_registerName(CString::new("path").unwrap().as_ptr());
        let path_ns = objc_msg_send_id(url, path_sel) as CFStringRef;
        if let Some(path) = cf_string_to_rust(path_ns) {
            if !path.is_empty() {
                return Some(path);
            }
        }
        None
    }
}

// ─── CoreWLAN — Wi-Fi SSID, PHY mode, band, security, RSSI, and link rate ────
//
// The SystemConfiguration dynamic store key `State:/Network/Interface/*/AirPort`
// is not populated on macOS 15 Sequoia, so we use CoreWLAN for SSID, PHY mode,
// channel band, security, RSSI, and transmit rate. `NSString` is toll-free bridged
// with `CFStringRef`.

#[link(name = "CoreWLAN", kind = "framework")]
extern "C" {}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const i8) -> *mut c_void;
    fn sel_registerName(str: *const i8) -> *mut c_void;
    fn objc_msgSend();
}

/// Invoke a zero-argument Objective-C selector returning an object pointer (`id`).
///
/// # Safety
/// `self_` must be a valid Objective-C object or class pointer and `op` must be a valid
/// selector with signature `id (*)(id, SEL)`. Never call `objc_msgSend` through a C
/// variadic prototype: on `aarch64-apple-darwin` variadic arguments are placed on the
/// stack instead of registers, and redeclaring `objc_msgSend` with multiple clashing
/// `#[link_name]` signatures is unsound in Rust/LLVM.
unsafe fn objc_msg_send_id(self_: *mut c_void, op: *mut c_void) -> *mut c_void {
    type FnType = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    // SAFETY: `objc_msgSend` is cast to the exact non-variadic ABI expected by the
    // Objective-C runtime for `(id, SEL) -> id`.
    let f: FnType = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { f(self_, op) }
}

/// Invoke a one-object-argument Objective-C selector returning an object pointer (`id`).
///
/// # Safety
/// `self_` and `arg` must be valid Objective-C pointers and `op` must have signature
/// `id (*)(id, SEL, id)`.
unsafe fn objc_msg_send_id_id(
    self_: *mut c_void,
    op: *mut c_void,
    arg: *mut c_void,
) -> *mut c_void {
    type FnType = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
    // SAFETY: `objc_msgSend` is cast to the exact non-variadic ABI for `(id, SEL, id) -> id`.
    let f: FnType = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { f(self_, op, arg) }
}

/// Invoke a one-`CGFloat` (`f64`) Objective-C selector returning an object pointer (`id`).
///
/// # Safety
/// `self_` must be a valid Objective-C pointer and `op` must have signature
/// `id (*)(id, SEL, CGFloat)`.
unsafe fn objc_msg_send_id_f64(self_: *mut c_void, op: *mut c_void, arg: f64) -> *mut c_void {
    type FnType = unsafe extern "C" fn(*mut c_void, *mut c_void, f64) -> *mut c_void;
    // SAFETY: `objc_msgSend` is cast to the exact non-variadic ABI for `(id, SEL, f64) -> id`.
    let f: FnType = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { f(self_, op, arg) }
}

/// Invoke a zero-argument Objective-C selector returning `double` (`f64`).
///
/// # Safety
/// `self_` must be a valid Objective-C object pointer and `op` must have signature
/// `double (*)(id, SEL)` (valid on both `aarch64` and `x86_64`, where `objc_msgSend_fpret`
/// is only for `long double`).
unsafe fn objc_msg_send_f64(self_: *mut c_void, op: *mut c_void) -> f64 {
    type FnType = unsafe extern "C" fn(*mut c_void, *mut c_void) -> f64;
    // SAFETY: `objc_msgSend` is cast to the exact non-variadic ABI for `(id, SEL) -> f64`.
    let f: FnType = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { f(self_, op) }
}

/// Invoke a zero-argument Objective-C selector returning `NSInteger` (`isize`).
///
/// # Safety
/// `self_` must be a valid Objective-C object pointer and `op` must have signature
/// `NSInteger (*)(id, SEL)`.
unsafe fn objc_msg_send_isize(self_: *mut c_void, op: *mut c_void) -> isize {
    type FnType = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
    // SAFETY: `objc_msgSend` is cast to the exact non-variadic ABI for `(id, SEL) -> isize`.
    let f: FnType = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { f(self_, op) }
}

/// Invoke a zero-argument Objective-C selector returning `BOOL` (`u8` / `bool`).
///
/// # Safety
/// `self_` must be a valid Objective-C object pointer and `op` must have signature
/// `BOOL (*)(id, SEL)`.
unsafe fn objc_msg_send_bool(self_: *mut c_void, op: *mut c_void) -> bool {
    type FnType = unsafe extern "C" fn(*mut c_void, *mut c_void) -> u8;
    // SAFETY: `objc_msgSend` is cast to the exact non-variadic ABI for `(id, SEL) -> u8`.
    let f: FnType = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { f(self_, op) != 0 }
}

/// Invoke a one-selector Objective-C method returning `BOOL` (`u8` / `bool`), e.g.
/// `[obj respondsToSelector:sel]`.
///
/// # Safety
/// `self_` must be a valid Objective-C object or class pointer, `op` must have signature
/// `BOOL (*)(id, SEL, SEL)`, and `sel` must be a valid `SEL`.
unsafe fn objc_msg_send_bool_sel(self_: *mut c_void, op: *mut c_void, sel: *mut c_void) -> bool {
    type FnType = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> u8;
    // SAFETY: `objc_msgSend` is cast to the exact non-variadic ABI for `(id, SEL, SEL) -> u8`.
    let f: FnType = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { f(self_, op, sel) != 0 }
}

/// Invoke a zero-argument Objective-C selector returning `uint8_t` (`u8`).
///
/// # Safety
/// `self_` must be a valid Objective-C object pointer and `op` must have signature
/// `uint8_t (*)(id, SEL)`.
unsafe fn objc_msg_send_u8(self_: *mut c_void, op: *mut c_void) -> u8 {
    type FnType = unsafe extern "C" fn(*mut c_void, *mut c_void) -> u8;
    // SAFETY: `objc_msgSend` is cast to the exact non-variadic ABI for `(id, SEL) -> u8`.
    let f: FnType = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { f(self_, op) }
}

/// Map a CoreWLAN `CWPHYMode` enum value to a display string.
pub fn cw_phy_mode_label(phy: isize) -> Option<&'static str> {
    match phy {
        1 => Some("802.11a"),
        2 => Some("802.11b"),
        3 => Some("802.11g"),
        4 => Some("802.11n (Wi-Fi 4)"),
        5 => Some("802.11ac (Wi-Fi 5)"),
        6 => Some("802.11ax (Wi-Fi 6)"),
        7 => Some("802.11be (Wi-Fi 7)"),
        _ => None,
    }
}

/// Map a CoreWLAN `CWPHYMode` enum value to a canonical short 802.11 standard string.
pub fn cw_phy_standard_short(phy: isize) -> Option<&'static str> {
    match phy {
        1 => Some("802.11a"),
        2 => Some("802.11b"),
        3 => Some("802.11g"),
        4 => Some("802.11n"),
        5 => Some("802.11ac"),
        6 => Some("802.11ax"),
        7 => Some("802.11be"),
        _ => None,
    }
}

/// Map a CoreWLAN `CWChannelBand` enum value to a frequency band string.
pub fn cw_channel_band_label(band: isize) -> Option<&'static str> {
    match band {
        1 => Some("2.4 GHz"),
        2 => Some("5 GHz"),
        3 => Some("6 GHz"),
        _ => None,
    }
}

/// Map a CoreWLAN `CWChannelWidth` enum value to a bandwidth in MHz.
pub fn cw_channel_width_mhz(width: isize) -> Option<u16> {
    match width {
        1 => Some(20),
        2 => Some(40),
        3 => Some(80),
        4 => Some(160),
        5 => Some(320),
        _ => None,
    }
}

/// Convert a CoreWLAN `(channelBand, channelNumber)` pair to center frequency in MHz.
pub fn cw_band_channel_to_freq_mhz(band: isize, channel: isize) -> Option<u32> {
    if channel <= 0 {
        return None;
    }
    let ch = channel as u32;
    match band {
        1 if (1..=13).contains(&ch) => Some(2407 + 5 * ch),
        1 if ch == 14 => Some(2484),
        2 if (32..=177).contains(&ch) => Some(5000 + 5 * ch),
        3 if (1..=233).contains(&ch) => Some(5950 + 5 * ch),
        _ => None,
    }
}

/// Map a CoreWLAN `CWSecurity` enum value to a security mode display string.
pub fn cw_security_label(sec: isize) -> Option<&'static str> {
    match sec {
        0 => Some("Open"),
        1 => Some("WEP"),
        2 => Some("WPA Personal"),
        3 => Some("WPA/WPA2 Personal"),
        4 => Some("WPA2 Personal"),
        5 => Some("Personal"),
        6 => Some("Dynamic WEP"),
        7 => Some("WPA Enterprise"),
        8 => Some("WPA/WPA2 Enterprise"),
        9 => Some("WPA2 Enterprise"),
        10 => Some("Enterprise"),
        11 => Some("WPA3 Personal"),
        12 => Some("WPA3 Enterprise"),
        13 => Some("WPA2/WPA3 Personal"),
        14 => Some("OWE"),
        15 => Some("OWE Transition"),
        _ => None,
    }
}

/// Convert a Wi-Fi RSSI value in dBm (`-100..=-1`) to a signal quality percentage (`0..=100`).
pub fn rssi_to_signal_percent(rssi: isize) -> Option<u8> {
    if (-100..0).contains(&rssi) {
        Some(((rssi + 100) * 2).clamp(0, 100) as u8)
    } else {
        None
    }
}

/// Pure helper: format macOS CoreWLAN association details into a single display string.
///
/// Avoids `" - "` and nested parentheses inside the connection summary so `split_wifi_line`
/// and `redact_wifi` in `retch` handle hardware splitting and SSID redaction cleanly.
#[allow(clippy::too_many_arguments)]
pub fn format_macos_wifi(
    ssid: Option<&str>,
    phy_mode: isize,
    channel_band: isize,
    channel_num: isize,
    channel_width: isize,
    security: isize,
    rssi: isize,
    rate_mbps: Option<u64>,
) -> Option<String> {
    let head = ssid
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "<redacted>")
        .unwrap_or("Connected");

    let mut attrs: Vec<String> = Vec::new();
    if let Some(phy) = cw_phy_mode_label(phy_mode) {
        attrs.push(phy.to_string());
    }
    if let Some(band) = cw_channel_band_label(channel_band) {
        let mut radio = vec![band.to_string()];
        if channel_num > 0 {
            radio.push(format!("ch {channel_num}"));
        }
        if let Some(width_mhz) = cw_channel_width_mhz(channel_width) {
            radio.push(format!("{width_mhz}MHz"));
        }
        attrs.push(radio.join(" "));
    }
    if let Some(sec) = cw_security_label(security) {
        attrs.push(sec.to_string());
    }
    if let Some(pct) = rssi_to_signal_percent(rssi) {
        attrs.push(format!("{rssi} dBm / {pct}%"));
    }
    if let Some(rate) = rate_mbps.filter(|&r| r > 0) {
        attrs.push(format!("↑{rate} Mbps"));
    }

    if head == "Connected" && attrs.is_empty() {
        return None;
    }
    if attrs.is_empty() {
        Some(head.to_string())
    } else {
        Some(format!("{head} ({})", attrs.join(", ")))
    }
}

/// Raw structured CoreWLAN snapshot used by both `get_wifi_info()` and `live::io`.
struct RawMacWifi {
    interface_name: Option<String>,
    ssid: Option<String>,
    phy_mode: isize,
    channel_band: isize,
    channel_num: isize,
    channel_width: isize,
    security: isize,
    rssi: isize,
    rate_f64: f64,
}

fn query_macos_wifi_raw() -> Option<RawMacWifi> {
    // SAFETY: Each selector is invoked through the non-variadic `objc_msg_send_*` helper
    // matching its exact Objective-C return and argument types.
    unsafe {
        let cls_name = CString::new("CWWiFiClient").unwrap();
        let cls = objc_getClass(cls_name.as_ptr());
        if cls.is_null() {
            return None;
        }
        let shared_sel = sel_registerName(CString::new("sharedWiFiClient").unwrap().as_ptr());
        let client = objc_msg_send_id(cls, shared_sel);
        if client.is_null() {
            return None;
        }
        let iface_sel = sel_registerName(CString::new("interface").unwrap().as_ptr());
        let iface = objc_msg_send_id(client, iface_sel);
        if iface.is_null() {
            return None;
        }

        let name_sel = sel_registerName(CString::new("interfaceName").unwrap().as_ptr());
        let interface_name = cf_string_to_rust(objc_msg_send_id(iface, name_sel) as CFStringRef);

        let rate_sel = sel_registerName(CString::new("transmitRate").unwrap().as_ptr());
        let rate_f64 = objc_msg_send_f64(iface, rate_sel);

        let phy_sel = sel_registerName(CString::new("activePHYMode").unwrap().as_ptr());
        let phy_mode = objc_msg_send_isize(iface, phy_sel);

        let ch_sel = sel_registerName(CString::new("wlanChannel").unwrap().as_ptr());
        let ch_obj = objc_msg_send_id(iface, ch_sel);
        let (channel_band, channel_num, channel_width) = if !ch_obj.is_null() {
            let band_sel = sel_registerName(CString::new("channelBand").unwrap().as_ptr());
            let num_sel = sel_registerName(CString::new("channelNumber").unwrap().as_ptr());
            let width_sel = sel_registerName(CString::new("channelWidth").unwrap().as_ptr());
            (
                objc_msg_send_isize(ch_obj, band_sel),
                objc_msg_send_isize(ch_obj, num_sel),
                objc_msg_send_isize(ch_obj, width_sel),
            )
        } else {
            (0, 0, 0)
        };

        let sec_sel = sel_registerName(CString::new("security").unwrap().as_ptr());
        let security = objc_msg_send_isize(iface, sec_sel);

        let rssi_sel = sel_registerName(CString::new("rssiValue").unwrap().as_ptr());
        let rssi = objc_msg_send_isize(iface, rssi_sel);

        let ssid_sel = sel_registerName(CString::new("ssid").unwrap().as_ptr());
        let ssid = cf_string_to_rust(objc_msg_send_id(iface, ssid_sel) as CFStringRef)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "<redacted>");

        Some(RawMacWifi {
            interface_name,
            ssid,
            phy_mode,
            channel_band,
            channel_num,
            channel_width,
            security,
            rssi,
            rate_f64,
        })
    }
}

/// Returns `(bsd_interface_name, WifiLinkData)` for the active CoreWLAN interface, or `None`
/// when disconnected or unavailable.
#[allow(dead_code)]
pub(crate) fn get_wifi_link_raw() -> Option<(String, crate::network::WifiLinkData)> {
    let raw = query_macos_wifi_raw()?;
    let iface = raw.interface_name?;
    let signal_pct = rssi_to_signal_percent(raw.rssi);
    let signal_dbm = signal_pct.map(|_| raw.rssi as i32);
    let tx_bitrate_mbps =
        (raw.rate_f64.is_finite() && raw.rate_f64 > 0.0).then_some(raw.rate_f64 as f32);
    let channel = (raw.channel_num > 0).then_some(raw.channel_num as u32);
    let freq_mhz = cw_band_channel_to_freq_mhz(raw.channel_band, raw.channel_num);
    let channel_width_mhz = cw_channel_width_mhz(raw.channel_width);
    let phy_standard = cw_phy_standard_short(raw.phy_mode).map(str::to_string);

    if raw.ssid.is_none()
        && phy_standard.is_none()
        && channel.is_none()
        && signal_dbm.is_none()
        && tx_bitrate_mbps.is_none()
    {
        return None;
    }

    Some((
        iface,
        crate::network::WifiLinkData {
            ssid: raw.ssid,
            signal_dbm,
            signal_pct,
            rx_bitrate_mbps: None,
            tx_bitrate_mbps,
            freq_mhz,
            channel,
            channel_width_mhz,
            phy_standard,
            expected_throughput_mbps: None,
            tx_retries: None,
            tx_failed: None,
            beacon_loss: None,
        },
    ))
}

/// Return a formatted Wi-Fi connection summary for the active interface via CoreWLAN.
///
/// macOS 10.15+ restricts SSID access to processes with Location Services authorization
/// (`CWInterface.ssid` returns nil). Even without Location Services, `activePHYMode`,
/// `wlanChannel` (`channelBand`, `channelNumber`, `channelWidth`), `security`, `rssiValue`,
/// and `transmitRate` are all readable without spawning any subprocesses.
pub fn get_wifi_info() -> Option<String> {
    let raw = query_macos_wifi_raw()?;
    let rate = (raw.rate_f64.is_finite() && raw.rate_f64 > 0.0).then_some(raw.rate_f64 as u64);
    format_macos_wifi(
        raw.ssid.as_deref(),
        raw.phy_mode,
        raw.channel_band,
        raw.channel_num,
        raw.channel_width,
        raw.security,
        raw.rssi,
        rate,
    )
}

/// Parse the SSID from `ipconfig getsummary <iface>` output.
///
/// Returns `None` when the SSID line is absent, empty, or the literal string
/// `<redacted>` (which macOS substitutes when Location Services is not
/// granted to the calling process).
#[cfg(test)]
pub fn parse_ipconfig_ssid(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("SSID :")
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty() && s != "<redacted>")
}

#[link(name = "Foundation", kind = "framework")]
extern "C" {}

/// Read the system Low Power Mode setting via `NSProcessInfo.processInfo.isLowPowerModeEnabled`.
///
/// Guards with `respondsToSelector:` so macOS releases older than macOS 12 Monterey omit cleanly.
pub fn detect_power_profile() -> Option<String> {
    // SAFETY: `NSProcessInfo`, `processInfo`, `respondsToSelector:`, and `isLowPowerModeEnabled`
    // are non-variadic Objective-C selectors invoked via exact non-variadic `objc_msgSend` casts.
    unsafe {
        let cls = objc_getClass(c"NSProcessInfo".as_ptr());
        if cls.is_null() {
            return None;
        }
        let sel_info = sel_registerName(c"processInfo".as_ptr());
        let sel_responds = sel_registerName(c"respondsToSelector:".as_ptr());
        let sel_lpm = sel_registerName(c"isLowPowerModeEnabled".as_ptr());
        if sel_info.is_null() || sel_responds.is_null() || sel_lpm.is_null() {
            return None;
        }
        let info = objc_msg_send_id(cls, sel_info);
        if info.is_null() || !objc_msg_send_bool_sel(info, sel_responds, sel_lpm) {
            return None;
        }
        let low_power = objc_msg_send_bool(info, sel_lpm);
        Some(crate::power::format_macos_low_power(low_power).to_string())
    }
}

/// RAII guard for IOKit object handles released via `IOObjectRelease`.
struct OwnedIOObject(IOService);
impl Drop for OwnedIOObject {
    fn drop(&mut self) {
        if self.0 != MACH_PORT_NULL {
            // SAFETY: handle came from an IOKit API transfer rule and is not used after drop.
            unsafe {
                IOObjectRelease(self.0);
            }
        }
    }
}

/// Live macOS GPU telemetry snapshot paired with optional `IOUserClient` samples.
#[cfg(feature = "live")]
pub struct MacGpuLiveEntry {
    pub usage: crate::gpu_usage::GpuUsageEntry,
    pub registry_id: u64,
    pub clients: Vec<crate::live::MacGpuClientSample>,
}

/// Reads an optional `accumulatedGPUTime` direct counter or `AppUsage` queue array sum from a user client.
#[cfg(feature = "live")]
unsafe fn read_macos_gpu_client_sample(
    child: IOService,
) -> Option<crate::live::MacGpuClientSample> {
    let mut class_buf = [0i8; 128];
    if IOObjectGetClass(child, class_buf.as_mut_ptr()) != 0 {
        return None;
    }
    let class_end = class_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(class_buf.len());
    let class_bytes = std::slice::from_raw_parts(class_buf.as_ptr() as *const u8, class_end);
    let class_name = std::str::from_utf8(class_bytes).ok()?;
    if !crate::live::is_macos_accel_client_class(class_name) {
        return None;
    }
    let creator = iokit_property_as_string(child, "IOUserClientCreator")?;
    let pid = crate::live::parse_macos_user_client_creator(&creator)?;

    let mut registry_entry_id: u64 = 0;
    if IORegistryEntryGetRegistryEntryID(child, &mut registry_entry_id) != 0 {
        return None;
    }

    // Prefer direct `accumulatedGPUTime` when present (matches Activity Monitor and avoids double-counting).
    let direct_raw = with_cfstring("accumulatedGPUTime", |k| {
        IORegistryEntryCreateCFProperty(child, k, kCFAllocatorDefault, 0)
    });
    if !direct_raw.is_null() {
        let _owned = OwnedCF(direct_raw);
        if CFGetTypeID(direct_raw) == CFNumberGetTypeID() {
            let mut v: i64 = -1;
            if CFNumberGetValue(
                direct_raw as CFNumberRef,
                kCFNumberSInt64Type,
                &mut v as *mut i64 as *mut c_void,
            ) && v >= 0
            {
                return Some(crate::live::MacGpuClientSample {
                    registry_entry_id,
                    pid,
                    gpu_time_ns: Some(v as u64),
                    queue_count: 0,
                });
            }
        }
    }

    let app_usage_raw = with_cfstring("AppUsage", |k| {
        IORegistryEntryCreateCFProperty(child, k, kCFAllocatorDefault, 0)
    });
    if !app_usage_raw.is_null() {
        let _owned = OwnedCF(app_usage_raw);
        if CFGetTypeID(app_usage_raw) == CFArrayGetTypeID() {
            let arr = app_usage_raw as CFArrayRef;
            let count = CFArrayGetCount(arr);
            let mut total_ns: u64 = 0;
            let mut queue_count: u32 = 0;
            let mut overflow = false;
            for idx in 0..count {
                let item = CFArrayGetValueAtIndex(arr, idx);
                if item.is_null() || CFGetTypeID(item) != CFDictionaryGetTypeID() {
                    continue;
                }
                if let Some(ns) = cf_dict_u64(item as CFDictionaryRef, "accumulatedGPUTime") {
                    match total_ns.checked_add(ns) {
                        Some(sum) => {
                            total_ns = sum;
                            queue_count = queue_count.saturating_add(1);
                        }
                        None => {
                            overflow = true;
                            break;
                        }
                    }
                }
            }
            let gpu_time_ns = (!overflow && queue_count > 0).then_some(total_ns);
            return Some(crate::live::MacGpuClientSample {
                registry_entry_id,
                pid,
                gpu_time_ns,
                queue_count,
            });
        }
    }

    Some(crate::live::MacGpuClientSample {
        registry_entry_id,
        pid,
        gpu_time_ns: None,
        queue_count: 0,
    })
}

/// Queries live GPU utilization, VRAM statistics, and optional per-process `IOUserClient` samples.
#[cfg(feature = "live")]
pub fn detect_gpu_usage_live(include_processes: bool) -> Vec<MacGpuLiveEntry> {
    let mut out = Vec::new();
    // SAFETY: IOKit service iteration and CoreFoundation dictionary reads obey Create/Get ownership.
    unsafe {
        let matching = IOServiceMatching(c"IOAccelerator".as_ptr());
        if matching.is_null() {
            return out;
        }
        let mut iter: IOIterator = MACH_PORT_NULL;
        if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter)
            != 0
            || iter == MACH_PORT_NULL
        {
            return out;
        }
        let _iter_guard = OwnedIOObject(iter);

        loop {
            let service = IOIteratorNext(iter);
            if service == MACH_PORT_NULL {
                break;
            }
            let _service_guard = OwnedIOObject(service);
            let Some(usage) = read_ioaccelerator_usage(service) else {
                continue;
            };
            let mut registry_id: u64 = 0;
            let _ = IORegistryEntryGetRegistryEntryID(service, &mut registry_id);
            let mut clients = Vec::new();
            if include_processes {
                let mut child_iter: IOIterator = MACH_PORT_NULL;
                if IORegistryEntryGetChildIterator(service, c"IOService".as_ptr(), &mut child_iter)
                    == 0
                    && child_iter != MACH_PORT_NULL
                {
                    let _child_iter_guard = OwnedIOObject(child_iter);
                    loop {
                        let child = IOIteratorNext(child_iter);
                        if child == MACH_PORT_NULL {
                            break;
                        }
                        let _child_guard = OwnedIOObject(child);
                        if let Some(sample) = read_macos_gpu_client_sample(child) {
                            clients.push(sample);
                        }
                    }
                }
            }
            out.push(MacGpuLiveEntry {
                usage,
                registry_id,
                clients,
            });
        }
    }
    out
}

unsafe fn read_ioaccelerator_usage(service: IOService) -> Option<crate::gpu_usage::GpuUsageEntry> {
    let perf_raw = with_cfstring("PerformanceStatistics", |k| {
        IORegistryEntryCreateCFProperty(service, k, kCFAllocatorDefault, 0)
    });
    if perf_raw.is_null() {
        return None;
    }
    let _owned_perf = OwnedCF(perf_raw);
    if CFGetTypeID(perf_raw) != CFDictionaryGetTypeID() {
        return None;
    }
    let perf_dict = perf_raw as CFDictionaryRef;

    let renderer_util_pct = cf_dict_i64(perf_dict, "Renderer Utilization %")
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v <= 100);
    let tiler_util_pct = cf_dict_i64(perf_dict, "Tiler Utilization %")
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v <= 100);
    let util_pct = cf_dict_i64(perf_dict, "Device Utilization %")
        .or_else(|| cf_dict_i64(perf_dict, "GPU Core Utilization"))
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v <= 100)
        .or(renderer_util_pct);

    let vram_used_bytes = cf_dict_i64(perf_dict, "In use system memory")
        .or_else(|| cf_dict_i64(perf_dict, "vramUsedBytes"))
        .and_then(|v| u64::try_from(v).ok())
        .filter(|&v| v > 0);

    let mut parent: IOService = MACH_PORT_NULL;
    let has_parent = IORegistryEntryGetParentEntry(service, c"IOService".as_ptr(), &mut parent)
        == 0
        && parent != MACH_PORT_NULL;
    let _parent_guard = OwnedIOObject(if has_parent { parent } else { MACH_PORT_NULL });

    let vram_total_mb = iokit_property_as_u64(service, "VRAM,totalMB").or_else(|| {
        has_parent
            .then(|| iokit_property_as_u64(parent, "VRAM,totalMB"))
            .flatten()
    });
    let vram_total_bytes = vram_total_mb.and_then(|mb| mb.checked_mul(1024 * 1024));

    let name = iokit_property_as_string(service, "model").or_else(|| {
        has_parent
            .then(|| iokit_property_as_string(parent, "model"))
            .flatten()
    });

    (util_pct.is_some()
        || vram_used_bytes.is_some()
        || renderer_util_pct.is_some()
        || tiler_util_pct.is_some())
    .then_some(crate::gpu_usage::GpuUsageEntry {
        name,
        util_pct,
        renderer_util_pct,
        tiler_util_pct,
        vram_used_bytes,
        vram_total_bytes,
    })
}

/// Queries live GPU utilization and VRAM statistics from IOKit `IOAccelerator` entries.
pub fn detect_gpu_usage() -> Vec<crate::gpu_usage::GpuUsageEntry> {
    let mut out = Vec::new();
    // SAFETY: IOKit service iteration and CoreFoundation dictionary reads obey Create/Get ownership.
    unsafe {
        let matching = IOServiceMatching(c"IOAccelerator".as_ptr());
        if matching.is_null() {
            return out;
        }
        let mut iter: IOIterator = MACH_PORT_NULL;
        if IOServiceGetMatchingServices(IOKIT_MAIN_PORT, matching as CFDictionaryRef, &mut iter)
            != 0
            || iter == MACH_PORT_NULL
        {
            return out;
        }
        let _iter_guard = OwnedIOObject(iter);

        loop {
            let service = IOIteratorNext(iter);
            if service == MACH_PORT_NULL {
                break;
            }
            let _service_guard = OwnedIOObject(service);
            if let Some(entry) = read_ioaccelerator_usage(service) {
                out.push(entry);
            }
        }
    }
    out
}

/// Read the ANE core count from an IOKit `H11ANEIn` service or DeviceTree entry.
///
/// Apple Silicon exposes `ANEDevicePropertyNumANECores` inside the `DeviceProperties`
/// dictionary (or directly on the registry node) and `num-cores` on DeviceTree nodes.
unsafe fn iokit_ane_core_count(entry: IOService) -> Option<u64> {
    if entry == MACH_PORT_NULL {
        return None;
    }
    let props_raw = with_cfstring("DeviceProperties", |k| {
        IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0)
    });
    if !props_raw.is_null() {
        let _owned_props = OwnedCF(props_raw);
        if CFGetTypeID(props_raw) == CFDictionaryGetTypeID() {
            if let Some(cores) =
                cf_dict_i64(props_raw as CFDictionaryRef, "ANEDevicePropertyNumANECores")
                    .and_then(|v| u64::try_from(v).ok())
                    .filter(|&n| n > 0)
            {
                return Some(cores);
            }
        }
    }
    iokit_property_as_u64(entry, "ANEDevicePropertyNumANECores")
        .or_else(|| iokit_property_as_u64(entry, "num-cores"))
        .filter(|&n| n > 0)
}

/// Detect the Apple Neural Engine (`H11ANEIn`) service and optional core count via IOKit.
///
/// Returns `None` when neither an `H11ANEIn` service nor `IODeviceTree:/arm-io/ane` exists
/// (e.g., Intel Macs or VMs without ANE passthrough), or `Some(cores)` with optional core count
/// from `DeviceProperties.ANEDevicePropertyNumANECores`, `ANEDevicePropertyNumANECores`, or
/// `num-cores`.
pub fn get_macos_ane() -> Option<Option<u64>> {
    // SAFETY: `IOServiceGetMatchingService` consumes a non-null dictionary from
    // `IOServiceMatching`; every non-null `IOService` port is released via `OwnedIOObject`.
    unsafe {
        let matching = IOServiceMatching(c"H11ANEIn".as_ptr());
        let mut service = if !matching.is_null() {
            IOServiceGetMatchingService(IOKIT_MAIN_PORT, matching as CFDictionaryRef)
        } else {
            MACH_PORT_NULL
        };
        if service == MACH_PORT_NULL {
            service =
                IORegistryEntryFromPath(IOKIT_MAIN_PORT, c"IODeviceTree:/arm-io/ane".as_ptr());
        }
        if service == MACH_PORT_NULL {
            return None;
        }
        let _service_guard = OwnedIOObject(service);

        let mut cores = iokit_ane_core_count(service);
        if cores.is_none() {
            let mut parent: IOService = MACH_PORT_NULL;
            if IORegistryEntryGetParentEntry(service, c"IOService".as_ptr(), &mut parent) == 0
                && parent != MACH_PORT_NULL
            {
                let _parent_guard = OwnedIOObject(parent);
                cores = iokit_ane_core_count(parent);
            }
        }
        if cores.is_none() {
            let dt = IORegistryEntryFromPath(IOKIT_MAIN_PORT, c"IODeviceTree:/arm-io/ane".as_ptr());
            if dt != MACH_PORT_NULL {
                let _dt_guard = OwnedIOObject(dt);
                cores = iokit_ane_core_count(dt);
            }
        }
        Some(cores)
    }
}

/// Function table dynamically resolved from `/usr/lib/libIOReport.dylib`.
///
/// Storing only function pointers (while keeping the system shared-cache dylib loaded for
/// process lifetime) avoids `unsafe impl Send/Sync` around raw `dlopen` handles.
struct IoReportFns {
    copy_channels_for_driver: unsafe extern "C" fn(IOService, u64, u64, u64) -> CFDictionaryRef,
    create_subscription: unsafe extern "C" fn(
        *const c_void,
        CFMutableDictionaryRef,
        *mut CFMutableDictionaryRef,
        u64,
        *const c_void,
    ) -> CFTypeRef,
    create_samples:
        unsafe extern "C" fn(CFTypeRef, CFMutableDictionaryRef, *const c_void) -> CFDictionaryRef,
    channel_get_format: unsafe extern "C" fn(CFTypeRef) -> i32,
    #[cfg(feature = "live")]
    channel_get_group: unsafe extern "C" fn(CFTypeRef) -> CFStringRef,
    #[cfg(feature = "live")]
    channel_get_subgroup: unsafe extern "C" fn(CFTypeRef) -> CFStringRef,
    #[cfg(feature = "live")]
    channel_get_name: unsafe extern "C" fn(CFTypeRef) -> CFStringRef,
    state_get_count: unsafe extern "C" fn(CFTypeRef) -> i32,
    state_get_name_for_index: unsafe extern "C" fn(CFTypeRef, i32) -> CFStringRef,
    state_get_residency: unsafe extern "C" fn(CFTypeRef, i32) -> i64,
}

fn load_ioreport() -> Option<&'static IoReportFns> {
    static IOREPORT: std::sync::OnceLock<Option<IoReportFns>> = std::sync::OnceLock::new();
    IOREPORT
        .get_or_init(|| {
            use crate::gpu_api::dl;
            let lib = dl::open(c"/usr/lib/libIOReport.dylib")?;
            let copy_channels_for_driver = dl::sym(lib, c"IOReportCopyChannelsForDriver")?;
            let create_subscription = dl::sym(lib, c"IOReportCreateSubscription")?;
            let create_samples = dl::sym(lib, c"IOReportCreateSamples")?;
            let channel_get_format = dl::sym(lib, c"IOReportChannelGetFormat")?;
            #[cfg(feature = "live")]
            let channel_get_group = dl::sym(lib, c"IOReportChannelGetGroup")?;
            #[cfg(feature = "live")]
            let channel_get_subgroup = dl::sym(lib, c"IOReportChannelGetSubGroup")?;
            #[cfg(feature = "live")]
            let channel_get_name = dl::sym(lib, c"IOReportChannelGetChannelName")?;
            let state_get_count = dl::sym(lib, c"IOReportStateGetCount")?;
            let state_get_name_for_index = dl::sym(lib, c"IOReportStateGetNameForIndex")?;
            let state_get_residency = dl::sym(lib, c"IOReportStateGetResidency")?;
            // SAFETY: each symbol is resolved from Apple's `/usr/lib/libIOReport.dylib` and
            // transmuted to its documented C ABI signature. The handle is intentionally kept
            // open for process lifetime so these pointers stay valid.
            unsafe {
                Some(IoReportFns {
                    copy_channels_for_driver: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(IOService, u64, u64, u64) -> CFDictionaryRef,
                    >(copy_channels_for_driver),
                    create_subscription: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(
                            *const c_void,
                            CFMutableDictionaryRef,
                            *mut CFMutableDictionaryRef,
                            u64,
                            *const c_void,
                        ) -> CFTypeRef,
                    >(create_subscription),
                    create_samples: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(
                            CFTypeRef,
                            CFMutableDictionaryRef,
                            *const c_void,
                        ) -> CFDictionaryRef,
                    >(create_samples),
                    channel_get_format: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef) -> i32,
                    >(channel_get_format),
                    #[cfg(feature = "live")]
                    channel_get_group: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef) -> CFStringRef,
                    >(channel_get_group),
                    #[cfg(feature = "live")]
                    channel_get_subgroup: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef) -> CFStringRef,
                    >(channel_get_subgroup),
                    #[cfg(feature = "live")]
                    channel_get_name: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef) -> CFStringRef,
                    >(channel_get_name),
                    state_get_count: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef) -> i32,
                    >(state_get_count),
                    state_get_name_for_index: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef, i32) -> CFStringRef,
                    >(state_get_name_for_index),
                    state_get_residency: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef, i32) -> i64,
                    >(state_get_residency),
                })
            }
        })
        .as_ref()
}

/// Natural sort key splitting trailing ASCII digits so `"PCPU2"` orders before `"PCPU10"`.
#[cfg(any(feature = "live", test))]
fn natural_channel_key(name: &str) -> (&str, u64) {
    let idx = name
        .rfind(|c: char| !c.is_ascii_digit())
        .map_or(0, |pos| pos + 1);
    let prefix = &name[..idx];
    let num = name[idx..].parse::<u64>().unwrap_or(0);
    (prefix, num)
}

/// Returns `true` for `IOReport` P-state names representing idle/powered-down residency.
#[cfg(any(feature = "live", test))]
fn is_idle_pstate_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_uppercase().as_str(),
        "IDLE" | "DOWN" | "OFF" | "SW_OFF"
    )
}

/// Computes an active-residency-weighted frequency in MHz from two `IOReport` state snapshots.
///
/// Non-idle states are mapped sequentially onto `active_freqs_mhz` (clamped at the top entry
/// when `IOReport` exposes more P-state buckets than `pmgr`/`sgx` entries). When `total_ticks > 0`
/// but `active_ticks == 0`, returns `Some(0)` if `idle_returns_zero` (GPU) or the lowest active
/// frequency otherwise (CPU).
#[cfg(any(feature = "live", test))]
pub(crate) fn compute_weighted_pstate_mhz(
    prev: &[(String, u64)],
    curr: &[(String, u64)],
    active_freqs_mhz: &[u64],
    idle_returns_zero: bool,
) -> Option<u64> {
    if active_freqs_mhz.is_empty() || prev.len() != curr.len() {
        return None;
    }
    let mut total_ticks = 0u64;
    let mut active_ticks = 0u64;
    let mut weighted_sum = 0.0f64;
    let mut active_idx = 0usize;

    for ((_, prev_t), (name, curr_t)) in prev.iter().zip(curr.iter()) {
        let delta = curr_t.saturating_sub(*prev_t);
        total_ticks = total_ticks.saturating_add(delta);
        if !is_idle_pstate_name(name) {
            let freq = active_freqs_mhz[active_idx.min(active_freqs_mhz.len() - 1)];
            active_idx += 1;
            active_ticks = active_ticks.saturating_add(delta);
            weighted_sum += delta as f64 * freq as f64;
        }
    }

    if active_ticks > 0 {
        Some((weighted_sum / active_ticks as f64).round() as u64)
    } else if total_ticks > 0 {
        if idle_returns_zero {
            Some(0)
        } else {
            active_freqs_mhz.first().copied()
        }
    } else {
        None
    }
}

/// Persistent per-driver `IOReport` subscription avoiding repeated system-wide channel scans.
#[cfg(feature = "live")]
struct IoReportDriverSub {
    _sub: OwnedCF,
    _sub_ch: OwnedCF,
    sub_raw: CFTypeRef,
    sub_ch_raw: CFMutableDictionaryRef,
}

// SAFETY: `_sub` (`IOReportSubscriptionRef`) and `_sub_ch` (`CFMutableDictionaryRef`) are
// exclusively owned CoreFoundation objects with no thread affinity, never shared across threads
// (`!Sync`), accessed solely via `&mut self`, and released via `CFRelease` on drop.
#[cfg(feature = "live")]
unsafe impl Send for IoReportDriverSub {}

#[cfg(feature = "live")]
impl IoReportDriverSub {
    fn open_for_service_class(cls: &std::ffi::CStr) -> Option<Self> {
        let ior = load_ioreport()?;
        // SAFETY: `IOServiceGetMatchingService` consumes `matching`; `OwnedIOObject` releases the
        // service port and `OwnedCF` releases every owned CoreFoundation object on drop or early
        // return.
        unsafe {
            let matching = IOServiceMatching(cls.as_ptr());
            if matching.is_null() {
                return None;
            }
            let service = IOServiceGetMatchingService(IOKIT_MAIN_PORT, matching as CFDictionaryRef);
            if service == MACH_PORT_NULL {
                return None;
            }
            let _service_guard = OwnedIOObject(service);

            let channels = (ior.copy_channels_for_driver)(service, 0, 0, 0);
            if channels.is_null() {
                return None;
            }
            let _channels_guard = OwnedCF(channels);
            ioreport_channels_array(channels)?;

            let mutable = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, channels);
            if mutable.is_null() {
                return None;
            }
            let _mutable_guard = OwnedCF(mutable as CFTypeRef);

            let mut sub_ch: CFMutableDictionaryRef = ptr::null_mut();
            let sub = (ior.create_subscription)(ptr::null(), mutable, &mut sub_ch, 0, ptr::null());
            if sub.is_null() {
                if !sub_ch.is_null() {
                    let _sub_ch_guard = OwnedCF(sub_ch as CFTypeRef);
                }
                return None;
            }
            if sub_ch.is_null() {
                let _sub_guard = OwnedCF(sub);
                return None;
            }
            Some(Self {
                _sub: OwnedCF(sub),
                _sub_ch: OwnedCF(sub_ch as CFTypeRef),
                sub_raw: sub,
                sub_ch_raw: sub_ch,
            })
        }
    }

    fn sample_state_channels(
        &mut self,
        group_filter: &str,
        subgroup_filter: &str,
    ) -> Vec<(String, Vec<(String, u64)>)> {
        const IO_REPORT_FORMAT_STATE: i32 = 2;
        let Some(ior) = load_ioreport() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        // SAFETY: `sub_raw` and `sub_ch_raw` remain valid for the lifetime of `self`; `sample` is
        // wrapped in `OwnedCF`; `channel_get_*` and `state_get_name_for_index` return borrowed
        // CFString references ("Get" rule).
        unsafe {
            let sample = (ior.create_samples)(self.sub_raw, self.sub_ch_raw, ptr::null());
            if sample.is_null() {
                return out;
            }
            let _sample_guard = OwnedCF(sample);
            let Some(arr) = ioreport_channels_array(sample) else {
                return out;
            };
            let count = CFArrayGetCount(arr);
            for i in 0..count {
                let elem = CFArrayGetValueAtIndex(arr, i);
                if elem.is_null() || (ior.channel_get_format)(elem) != IO_REPORT_FORMAT_STATE {
                    continue;
                }
                let grp_ref = (ior.channel_get_group)(elem);
                let subg_ref = (ior.channel_get_subgroup)(elem);
                if grp_ref.is_null()
                    || subg_ref.is_null()
                    || CFGetTypeID(grp_ref) != CFStringGetTypeID()
                    || CFGetTypeID(subg_ref) != CFStringGetTypeID()
                {
                    continue;
                }
                if cf_string_to_rust(grp_ref).as_deref() != Some(group_filter)
                    || cf_string_to_rust(subg_ref).as_deref() != Some(subgroup_filter)
                {
                    continue;
                }
                let name_ref = (ior.channel_get_name)(elem);
                let ch_name = if !name_ref.is_null() && CFGetTypeID(name_ref) == CFStringGetTypeID()
                {
                    cf_string_to_rust(name_ref).unwrap_or_default()
                } else {
                    String::new()
                };
                if ch_name.is_empty() {
                    continue;
                }
                let state_count = (ior.state_get_count)(elem);
                if state_count <= 0 {
                    continue;
                }
                let mut states = Vec::with_capacity(state_count as usize);
                for idx in 0..state_count {
                    let sname_ref = (ior.state_get_name_for_index)(elem, idx);
                    let sname =
                        if !sname_ref.is_null() && CFGetTypeID(sname_ref) == CFStringGetTypeID() {
                            cf_string_to_rust(sname_ref).unwrap_or_default()
                        } else {
                            String::new()
                        };
                    let res = (ior.state_get_residency)(elem, idx).max(0) as u64;
                    states.push((sname, res));
                }
                out.push((ch_name, states));
            }
        }
        out
    }
}

/// Live Apple Silicon per-core E/P frequency sampler backed by `ApplePMGR` `IOReport` P-states.
#[cfg(feature = "live")]
pub(crate) struct MacCpuFreqSampler {
    sub: IoReportDriverSub,
    e_freqs: Vec<u64>,
    p_freqs: Vec<u64>,
    prev_core: std::collections::HashMap<String, Vec<(String, u64)>>,
    prev_complex: std::collections::HashMap<String, Vec<(String, u64)>>,
}

#[cfg(feature = "live")]
impl MacCpuFreqSampler {
    pub(crate) fn open() -> Option<Self> {
        let dvfs = get_apple_silicon_dvfs_tables();
        if dvfs.e_core_mhz.is_empty() && dvfs.p_core_mhz.is_empty() {
            return None;
        }
        let sub = IoReportDriverSub::open_for_service_class(c"ApplePMGR")?;
        Some(Self {
            sub,
            e_freqs: dvfs.e_core_mhz,
            p_freqs: dvfs.p_core_mhz,
            prev_core: std::collections::HashMap::new(),
            prev_complex: std::collections::HashMap::new(),
        })
    }

    pub(crate) fn sample_core_freqs(
        &mut self,
        per_core_kind: &[crate::live::CoreKind],
    ) -> Vec<Option<u64>> {
        let core_rows = self
            .sub
            .sample_state_channels("CPU Stats", "CPU Core Performance States");
        let complex_rows = self
            .sub
            .sample_state_channels("CPU Stats", "CPU Complex Performance States");

        let mut e_channels: Vec<(String, Vec<(String, u64)>)> = Vec::new();
        let mut p_channels: Vec<(String, Vec<(String, u64)>)> = Vec::new();
        for row in core_rows {
            if row.0.starts_with("ECPU") {
                e_channels.push(row);
            } else if row.0.starts_with("PCPU") {
                p_channels.push(row);
            }
        }
        e_channels.sort_by(|a, b| natural_channel_key(&a.0).cmp(&natural_channel_key(&b.0)));
        p_channels.sort_by(|a, b| natural_channel_key(&a.0).cmp(&natural_channel_key(&b.0)));

        let mut next_core = std::collections::HashMap::new();
        let mut next_complex = std::collections::HashMap::new();
        for (name, states) in complex_rows {
            next_complex.insert(name, states);
        }

        let compute_cluster_fallback = |cluster_key: &str, freqs: &[u64]| -> Option<u64> {
            let curr = next_complex.get(cluster_key)?;
            if let Some(prev) = self.prev_complex.get(cluster_key) {
                compute_weighted_pstate_mhz(prev, curr, freqs, false)
            } else {
                freqs.last().copied()
            }
        };
        let e_fallback = compute_cluster_fallback("ECPU", &self.e_freqs);
        let p_fallback = compute_cluster_fallback("PCPU", &self.p_freqs);

        let e_vals: Vec<Option<u64>> = e_channels
            .into_iter()
            .map(|(name, states)| {
                let mhz = if let Some(prev) = self.prev_core.get(&name) {
                    compute_weighted_pstate_mhz(prev, &states, &self.e_freqs, false)
                } else {
                    self.e_freqs.last().copied()
                };
                next_core.insert(name, states);
                mhz.or(e_fallback)
            })
            .collect();
        let p_vals: Vec<Option<u64>> = p_channels
            .into_iter()
            .map(|(name, states)| {
                let mhz = if let Some(prev) = self.prev_core.get(&name) {
                    compute_weighted_pstate_mhz(prev, &states, &self.p_freqs, false)
                } else {
                    self.p_freqs.last().copied()
                };
                next_core.insert(name, states);
                mhz.or(p_fallback)
            })
            .collect();

        self.prev_core = next_core;
        self.prev_complex = next_complex;

        let mut e_idx = 0usize;
        let mut p_idx = 0usize;
        per_core_kind
            .iter()
            .map(|kind| match kind {
                crate::live::CoreKind::Efficiency => {
                    let v = e_vals.get(e_idx).copied().flatten().or(e_fallback);
                    e_idx += 1;
                    v
                }
                crate::live::CoreKind::Performance => {
                    let v = p_vals.get(p_idx).copied().flatten().or(p_fallback);
                    p_idx += 1;
                    v
                }
                crate::live::CoreKind::Standard => None,
            })
            .collect()
    }
}

/// Live Apple Silicon GPU clock sampler backed by `AGXAccelerator` `IOReport` `GPUPH` P-states.
#[cfg(feature = "live")]
pub(crate) struct MacGpuClockSampler {
    sub: IoReportDriverSub,
    gpu_freqs: Vec<u64>,
    prev_gpuph: Option<Vec<(String, u64)>>,
}

#[cfg(feature = "live")]
impl MacGpuClockSampler {
    pub(crate) fn open() -> Option<Self> {
        let dvfs = get_apple_silicon_dvfs_tables();
        if dvfs.gpu_mhz.is_empty() {
            return None;
        }
        let sub = IoReportDriverSub::open_for_service_class(c"AGXAccelerator")?;
        Some(Self {
            sub,
            gpu_freqs: dvfs.gpu_mhz,
            prev_gpuph: None,
        })
    }

    pub(crate) fn sample_gpu_mhz(&mut self) -> Option<u32> {
        let rows = self
            .sub
            .sample_state_channels("GPU Stats", "GPU Performance States");
        let curr = rows
            .into_iter()
            .find(|(name, _)| name == "GPUPH")
            .map(|(_, states)| states)?;
        let out = self.prev_gpuph.as_ref().and_then(|prev| {
            compute_weighted_pstate_mhz(prev, &curr, &self.gpu_freqs, true)
                .and_then(|m| u32::try_from(m).ok())
        });
        self.prev_gpuph = Some(curr);
        out
    }
}

// ─── AppleSMC — Live Fans & Power Rails ──────────────────────────────────────

#[cfg(any(feature = "live", test))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyDataVers {
    major: u8,
    minor: u8,
    build: u8,
    reserved: u8,
    release: u16,
}

#[cfg(any(feature = "live", test))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyDataPLimit {
    version: u16,
    length: u16,
    cpu_p_limit: u32,
    gpu_p_limit: u32,
    mem_p_limit: u32,
}

#[cfg(any(feature = "live", test))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyDataKeyInfo {
    data_size: u32,
    data_type: u32,
    data_attributes: u8,
}

#[cfg(any(feature = "live", test))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyData {
    key: u32,
    vers: SmcKeyDataVers,
    p_limit_data: SmcKeyDataPLimit,
    key_info: SmcKeyDataKeyInfo,
    result: u8,
    status: u8,
    data8: u8,
    data32: u32,
    bytes: [u8; 32],
}

#[cfg(any(feature = "live", test))]
fn smc_fourcc(key: &str) -> Option<u32> {
    let b = key.as_bytes();
    (b.len() == 4 && b.is_ascii()).then(|| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(any(feature = "live", test))]
fn parse_smc_numeric(data_type: [u8; 4], data_size: usize, raw: &[u8]) -> Option<f64> {
    if data_size > raw.len() {
        return None;
    }
    let slice = &raw[..data_size];
    let val = match (&data_type, data_size) {
        (b"flt ", 4) => f32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as f64,
        (b"fpe2", 2) => u16::from_be_bytes([slice[0], slice[1]]) as f64 / 4.0,
        (b"sp78", 2) => i16::from_be_bytes([slice[0], slice[1]]) as f64 / 256.0,
        (b"sp87", 2) => i16::from_be_bytes([slice[0], slice[1]]) as f64 / 128.0,
        (b"ui8 ", 1) => slice[0] as f64,
        (b"ui16", 2) => u16::from_be_bytes([slice[0], slice[1]]) as f64,
        (b"ui32", 4) => u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as f64,
        _ => return None,
    };
    val.is_finite().then_some(val)
}

#[cfg(any(feature = "live", test))]
fn parse_smc_fan_name(data_type: [u8; 4], data_size: usize, raw: &[u8]) -> Option<String> {
    if data_size > raw.len() {
        return None;
    }
    let slice = match &data_type {
        b"fds " if data_size >= 5 => &raw[4..data_size.min(16)],
        b"ch8*" if data_size >= 1 => &raw[..data_size],
        _ => return None,
    };
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = String::from_utf8_lossy(&slice[..end]);
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Persistent unprivileged `AppleSMC` user-client connection with cached key descriptors.
#[cfg(feature = "live")]
pub(crate) struct MacSmcConnection {
    conn: u32,
    key_info_cache: std::collections::HashMap<u32, Option<(u32, [u8; 4])>>,
}

#[cfg(feature = "live")]
impl Drop for MacSmcConnection {
    fn drop(&mut self) {
        if self.conn != MACH_PORT_NULL {
            // SAFETY: `self.conn` was returned by `IOServiceOpen` and is closed once on drop.
            unsafe {
                let _ = IOServiceClose(self.conn);
            }
        }
    }
}

#[cfg(feature = "live")]
impl MacSmcConnection {
    #[allow(deprecated)]
    pub(crate) fn open() -> Option<Self> {
        // SAFETY: `IOServiceGetMatchingService` consumes `matching`; `svc` is released via
        // `OwnedIOObject`; `conn` is owned and closed in `Drop`.
        unsafe {
            let matching = IOServiceMatching(c"AppleSMC".as_ptr());
            if matching.is_null() {
                return None;
            }
            let svc = IOServiceGetMatchingService(IOKIT_MAIN_PORT, matching as CFDictionaryRef);
            if svc == MACH_PORT_NULL {
                return None;
            }
            let _svc_guard = OwnedIOObject(svc);
            let mut conn: u32 = MACH_PORT_NULL;
            let kr = IOServiceOpen(svc, libc::mach_task_self(), 0, &mut conn);
            if kr != 0 || conn == MACH_PORT_NULL {
                return None;
            }
            Some(Self {
                conn,
                key_info_cache: std::collections::HashMap::new(),
            })
        }
    }

    fn call_smc(&self, input: &SmcKeyData) -> Option<SmcKeyData> {
        const KERNEL_INDEX_SMC: u32 = 2;
        let mut out = SmcKeyData::default();
        let mut out_size = std::mem::size_of::<SmcKeyData>();
        // SAFETY: `self.conn` is an open `AppleSMC` connection, and `input`/`out` are 80-byte
        // `#[repr(C)]` `SmcKeyData` structs matching `SMCKeyData_t`.
        let kr = unsafe {
            IOConnectCallStructMethod(
                self.conn,
                KERNEL_INDEX_SMC,
                (input as *const SmcKeyData).cast::<c_void>(),
                std::mem::size_of::<SmcKeyData>(),
                (&raw mut out).cast::<c_void>(),
                &raw mut out_size,
            )
        };
        (kr == 0 && out.result == 0).then_some(out)
    }

    fn key_info(&mut self, key_id: u32) -> Option<(u32, [u8; 4])> {
        const SMC_CMD_GET_KEY_INFO: u8 = 9;
        if let Some(cached) = self.key_info_cache.get(&key_id) {
            return *cached;
        }
        let input = SmcKeyData {
            key: key_id,
            data8: SMC_CMD_GET_KEY_INFO,
            ..SmcKeyData::default()
        };
        let info = self.call_smc(&input).and_then(|out| {
            let sz = out.key_info.data_size;
            (sz > 0 && sz <= 32).then_some((sz, out.key_info.data_type.to_be_bytes()))
        });
        self.key_info_cache.insert(key_id, info);
        info
    }

    fn read_raw(&mut self, key: &str) -> Option<([u8; 4], usize, [u8; 32])> {
        const SMC_CMD_READ_KEY: u8 = 5;
        let key_id = smc_fourcc(key)?;
        let (data_size, data_type) = self.key_info(key_id)?;
        let mut input = SmcKeyData {
            key: key_id,
            data8: SMC_CMD_READ_KEY,
            ..SmcKeyData::default()
        };
        input.key_info.data_size = data_size;
        let out = self.call_smc(&input)?;
        Some((data_type, data_size as usize, out.bytes))
    }

    fn read_numeric(&mut self, key: &str) -> Option<f64> {
        let (dt, sz, raw) = self.read_raw(key)?;
        parse_smc_numeric(dt, sz, &raw)
    }

    pub(crate) fn sample_fans(&mut self) -> Vec<crate::live::FanReading> {
        let num_fans = self
            .read_numeric("FNum")
            .map(|n| n.round() as i64)
            .filter(|&n| (0..=15).contains(&n))
            .unwrap_or(0) as u32;
        let mut out = Vec::with_capacity(num_fans as usize);
        for i in 0..num_fans {
            let Some(rpm_f) = self
                .read_numeric(&format!("F{i:X}Ac"))
                .filter(|v| (0.0..=30_000.0).contains(v))
            else {
                continue;
            };
            let max_rpm = self
                .read_numeric(&format!("F{i:X}Mx"))
                .filter(|v| (1.0..=30_000.0).contains(v))
                .map(|v| v.round() as u32);
            let label = self
                .read_raw(&format!("F{i:X}ID"))
                .and_then(|(dt, sz, raw)| parse_smc_fan_name(dt, sz, &raw))
                .unwrap_or_else(|| format!("Fan {}", i + 1));
            out.push(crate::live::FanReading {
                chip: "AppleSMC".to_string(),
                label,
                rpm: rpm_f.round() as u32,
                max_rpm,
            });
        }
        out
    }

    pub(crate) fn sample_power(&mut self) -> Vec<crate::live::PowerReading> {
        const RAILS: &[(&str, &str, bool)] = &[
            ("PSTR", "System Total", false),
            ("PDTR", "DC In", true),
            ("PCPC", "CPU Package", false),
            ("PG0R", "GPU", false),
        ];
        let mut out = Vec::new();
        for &(key, label, skip_near_zero) in RAILS {
            if let Some(watts) = self
                .read_numeric(key)
                .filter(|w| w.is_finite() && (0.0..=1_000.0).contains(w))
            {
                if skip_near_zero && watts <= 0.005 {
                    continue;
                }
                out.push(crate::live::PowerReading {
                    source: "AppleSMC".to_string(),
                    label: label.to_string(),
                    watts,
                });
            }
        }
        out
    }
}

/// Extract the `IOReportChannels` array pointer (borrowed, "Get" rule) if present and non-empty.
unsafe fn ioreport_channels_array(dict: CFDictionaryRef) -> Option<CFArrayRef> {
    if dict.is_null() || CFGetTypeID(dict) != CFDictionaryGetTypeID() {
        return None;
    }
    let arr = with_cfstring("IOReportChannels", |k| CFDictionaryGetValue(dict, k));
    if arr.is_null() || CFGetTypeID(arr) != CFArrayGetTypeID() {
        return None;
    }
    let arr = arr as CFArrayRef;
    (CFArrayGetCount(arr) > 0).then_some(arr)
}

/// Sample cumulative Apple Neural Engine `IOP State` residency ticks unprivileged via `IOReport`.
///
/// Walks upward from `H11ANEIn` to `RTBuddy(ANE)` using `IOReportCopyChannelsForDriver` (~0.3 ms
/// on Apple Silicon), avoiding the ~43 ms system-wide `IOReportCopyChannelsInGroup` scan.
/// Returns `None` on Intel Macs, VMs without ANE passthrough, or when `libIOReport.dylib` lacks
/// a state-format `Running` channel.
pub fn sample_macos_ane_ticks() -> Option<crate::npu_usage::MacAneTicks> {
    const IO_REPORT_FORMAT_STATE: i32 = 2;
    let ior = load_ioreport()?;

    // SAFETY: `IOServiceGetMatchingService` consumes a non-null dictionary from
    // `IOServiceMatching`. Every retained `IOService` port is wrapped in `OwnedIOObject` and
    // every CoreFoundation "Create"/"Copy" result is wrapped in `OwnedCF` before returning.
    unsafe {
        let matching = IOServiceMatching(c"H11ANEIn".as_ptr());
        if matching.is_null() {
            return None;
        }
        let service = IOServiceGetMatchingService(IOKIT_MAIN_PORT, matching as CFDictionaryRef);
        if service == MACH_PORT_NULL {
            return None;
        }

        let mut cur_guard = OwnedIOObject(service);
        let mut found_channels: Option<OwnedCF> = None;
        for _ in 0..5 {
            let cand = (ior.copy_channels_for_driver)(cur_guard.0, 0, 0, 0);
            if !cand.is_null() {
                let cand_guard = OwnedCF(cand);
                if ioreport_channels_array(cand).is_some() {
                    found_channels = Some(cand_guard);
                    break;
                }
            }
            let mut parent: IOService = MACH_PORT_NULL;
            if IORegistryEntryGetParentEntry(cur_guard.0, c"IOService".as_ptr(), &mut parent) != 0
                || parent == MACH_PORT_NULL
            {
                break;
            }
            cur_guard = OwnedIOObject(parent);
        }
        let channels = found_channels?;

        let mutable = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, channels.0);
        if mutable.is_null() {
            return None;
        }
        let _mutable_guard = OwnedCF(mutable as CFTypeRef);

        let mut sub_ch: CFMutableDictionaryRef = ptr::null_mut();
        let sub = (ior.create_subscription)(ptr::null(), mutable, &mut sub_ch, 0, ptr::null());
        if sub.is_null() {
            if !sub_ch.is_null() {
                let _sub_ch_guard = OwnedCF(sub_ch as CFTypeRef);
            }
            return None;
        }
        let _sub_guard = OwnedCF(sub);
        if sub_ch.is_null() {
            return None;
        }
        let _sub_ch_guard = OwnedCF(sub_ch as CFTypeRef);

        let sample = (ior.create_samples)(sub, sub_ch, ptr::null());
        if sample.is_null() {
            return None;
        }
        let _sample_guard = OwnedCF(sample);

        let arr = ioreport_channels_array(sample)?;
        let count = CFArrayGetCount(arr);
        for i in 0..count {
            let elem = CFArrayGetValueAtIndex(arr, i);
            if elem.is_null() || (ior.channel_get_format)(elem) != IO_REPORT_FORMAT_STATE {
                continue;
            }
            let state_count = (ior.state_get_count)(elem);
            if state_count <= 0 {
                continue;
            }
            let mut states = Vec::with_capacity(state_count as usize);
            for idx in 0..state_count {
                let name_ref = (ior.state_get_name_for_index)(elem, idx);
                let name = if !name_ref.is_null() && CFGetTypeID(name_ref) == CFStringGetTypeID() {
                    cf_string_to_rust(name_ref).unwrap_or_default()
                } else {
                    String::new()
                };
                let residency = (ior.state_get_residency)(elem, idx);
                states.push((name, residency));
            }
            let borrowed: Vec<(&str, i64)> = states.iter().map(|(s, v)| (s.as_str(), *v)).collect();
            if let Some(ticks) = crate::npu_usage::extract_ane_state_ticks(&borrowed) {
                return Some(ticks);
            }
        }
        None
    }
}

// ─── libproc — Native Process Table & Top Sampling ───────────────────────────

/// Snapshot of a single process's start time and cumulative Mach CPU ticks.
#[derive(Debug, Clone, Copy)]
pub struct MacProcSnap {
    /// Process start timestamp (`pbi_start_tvsec`) used to detect PID reuse.
    pub start_tvsec: u64,
    /// Cumulative user + system Mach timebase ticks (`pti_total_user + pti_total_system`).
    pub cpu_ticks: u64,
}

/// Baseline process snapshot for computing `top` CPU% and resident memory over a sampling window.
#[derive(Debug)]
pub struct MacTopSample {
    /// Timestamp captured right before the baseline process scan starts.
    pub taken_at: std::time::Instant,
    /// Map of PID to baseline snapshot.
    pub procs: std::collections::HashMap<i32, MacProcSnap>,
}

fn sanitize_pids(pids: &mut Vec<i32>, got: usize) {
    pids.truncate(got.min(pids.len()));
    // `proc_listallpids` returns `kernel_task` (PID 0) as a real entry; filter only negative sentinels.
    pids.retain(|&p| p >= 0);
}

/// Enumerate all active macOS process IDs via `libc::proc_listallpids`.
pub fn list_pids() -> Vec<i32> {
    // SAFETY: passing null buffer with size 0 queries the current process count.
    let count = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
    if count <= 0 {
        return Vec::new();
    }
    let mut cap = (count as usize).saturating_add(64);
    for attempt in 0..2 {
        let mut pids = vec![0i32; cap];
        let buf_bytes = i32::try_from(pids.len().saturating_mul(std::mem::size_of::<i32>()))
            .unwrap_or(i32::MAX);
        // SAFETY: `pids` is writable for `buf_bytes` bytes (`i32` matches `pid_t`/`c_int`).
        let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), buf_bytes) };
        if got <= 0 {
            return Vec::new();
        }
        let got_usize = got as usize;
        if got_usize >= pids.len() && attempt == 0 {
            cap = cap.saturating_mul(2);
            continue;
        }
        sanitize_pids(&mut pids, got_usize);
        return pids;
    }
    Vec::new()
}

/// Return the number of active macOS processes via `libc::proc_listallpids`.
pub fn process_count() -> usize {
    list_pids().len()
}

fn c_chars_to_string(buf: &[libc::c_char]) -> Option<String> {
    let bytes: Vec<u8> = buf
        .iter()
        .map(|&c| c as u8)
        .take_while(|&b| b != 0)
        .collect();
    if bytes.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn bsd_proc_name(pbi_name: &[libc::c_char], pbi_comm: &[libc::c_char]) -> Option<String> {
    c_chars_to_string(pbi_name).or_else(|| c_chars_to_string(pbi_comm))
}

fn pidpath_basename(path: &str) -> Option<String> {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn compute_macos_proc_cpu_pct(
    prev_ticks: u64,
    curr_ticks: u64,
    timebase_numer: u32,
    timebase_denom: u32,
    elapsed_ns: f64,
) -> f32 {
    if timebase_denom == 0 || !elapsed_ns.is_finite() || elapsed_ns <= 0.0 {
        return 0.0;
    }
    let delta = curr_ticks.saturating_sub(prev_ticks);
    let cpu_ns = (delta as f64) * (f64::from(timebase_numer) / f64::from(timebase_denom));
    let pct = (cpu_ns / elapsed_ns * 100.0) as f32;
    if pct.is_finite() {
        pct.max(0.0)
    } else {
        0.0
    }
}

fn proc_ancestors_with(
    start: u32,
    max: usize,
    read_proc: impl Fn(u32) -> Option<(String, u32)>,
) -> Vec<(u32, String)> {
    let mut chain: Vec<(u32, String)> = Vec::new();
    let mut pid = start;
    while chain.len() < max && pid != 0 {
        let Some((name, ppid)) = read_proc(pid) else {
            break;
        };
        chain.push((pid, name));
        if ppid == 0 || ppid == pid || chain.iter().any(|(seen, _)| *seen == ppid) {
            break;
        }
        pid = ppid;
    }
    chain
}

fn rank_top_candidates(candidates: &mut Vec<(u32, f32, u64, String)>, limit: usize) {
    candidates.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    candidates.truncate(limit);
}

fn get_proc_bsdinfo(pid: i32) -> Option<libc::proc_bsdinfo> {
    if pid < 0 {
        return None;
    }
    // SAFETY: `proc_bsdinfo` is a plain C struct of integer/char-array fields.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` points to writable `proc_bsdinfo` storage of `expected` bytes.
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<c_void>(),
            expected,
        )
    };
    (ret == expected).then_some(info)
}

fn get_proc_taskallinfo(pid: i32) -> Option<libc::proc_taskallinfo> {
    if pid < 0 {
        return None;
    }
    // SAFETY: `proc_taskallinfo` is a plain C struct of integer/char-array fields.
    let mut info: libc::proc_taskallinfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<libc::proc_taskallinfo>() as libc::c_int;
    // SAFETY: `info` points to writable `proc_taskallinfo` storage of `expected` bytes.
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKALLINFO,
            0,
            (&raw mut info).cast::<c_void>(),
            expected,
        )
    };
    (ret == expected).then_some(info)
}

#[allow(deprecated)]
fn mach_timebase() -> (u32, u32) {
    let mut info = libc::mach_timebase_info_data_t { numer: 0, denom: 0 };
    // SAFETY: `info` is a valid initialized `mach_timebase_info_data_t`.
    let rc = unsafe { libc::mach_timebase_info(&raw mut info) };
    if rc == libc::KERN_SUCCESS && info.denom > 0 {
        (info.numer, info.denom)
    } else {
        (1, 1)
    }
}

/// Walk macOS ancestor processes from the current process up to PID 1 using `PROC_PIDTBSDINFO`.
pub fn proc_ancestors(max: usize) -> Vec<(u32, String)> {
    proc_ancestors_with(std::process::id(), max, |pid| {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return None;
        };
        if let Some(bsd) = get_proc_bsdinfo(pid_i32) {
            let name = get_proc_pidpath(pid_i32)
                .as_deref()
                .and_then(pidpath_basename)
                .or_else(|| bsd_proc_name(&bsd.pbi_name, &bsd.pbi_comm))?;
            Some((name, bsd.pbi_ppid))
        } else {
            let name = get_proc_pidpath(pid_i32)
                .as_deref()
                .and_then(pidpath_basename)?;
            Some((name, 0))
        }
    })
}

/// Find the first running process matching a window-manager plugin predicate without `KERN_PROCARGS2`.
pub fn find_macos_wm_plugin(
    matcher: fn(&str) -> Option<&'static str>,
) -> Option<(i32, &'static str)> {
    for pid in list_pids() {
        let Some(bsd) = get_proc_bsdinfo(pid) else {
            continue;
        };
        let Some(name) = bsd_proc_name(&bsd.pbi_name, &bsd.pbi_comm) else {
            continue;
        };
        if let Some(display_name) = matcher(&name) {
            return Some((pid, display_name));
        }
    }
    None
}

/// Capture a baseline snapshot of all readable macOS processes for `top` CPU% computation.
pub fn sample_top_baseline(own_pid: u32) -> MacTopSample {
    let taken_at = std::time::Instant::now();
    let pids = list_pids();
    let mut procs = std::collections::HashMap::with_capacity(pids.len());
    let own = own_pid as i32;
    for pid in pids {
        if pid == own {
            continue;
        }
        let Some(info) = get_proc_taskallinfo(pid) else {
            continue;
        };
        procs.insert(
            pid,
            MacProcSnap {
                start_tvsec: info.pbsd.pbi_start_tvsec,
                cpu_ticks: info
                    .ptinfo
                    .pti_total_user
                    .saturating_add(info.ptinfo.pti_total_system),
            },
        );
    }
    MacTopSample { taken_at, procs }
}

/// Complete a `top` measurement against `baseline`, returning top `limit` `(name, pid, cpu%, mem_bytes)`
/// alongside a fresh [`MacTopSample`] capturing the current process snapshots for the next tick.
pub fn finish_top_sample_with_next(
    baseline: &MacTopSample,
    own_pid: u32,
    limit: usize,
) -> (Vec<(String, u32, f32, u64)>, MacTopSample) {
    let t1 = std::time::Instant::now();
    let elapsed_ns = t1
        .saturating_duration_since(baseline.taken_at)
        .as_secs_f64()
        * 1e9;
    let (numer, denom) = mach_timebase();
    let own = own_pid as i32;
    let pids = list_pids();
    let mut candidates: Vec<(u32, f32, u64, String)> = Vec::with_capacity(pids.len());
    let mut next_procs = std::collections::HashMap::with_capacity(pids.len());

    for pid in pids {
        if pid == own {
            continue;
        }
        let Some(info) = get_proc_taskallinfo(pid) else {
            continue;
        };
        let mem = info.ptinfo.pti_resident_size;
        let curr_ticks = info
            .ptinfo
            .pti_total_user
            .saturating_add(info.ptinfo.pti_total_system);
        next_procs.insert(
            pid,
            MacProcSnap {
                start_tvsec: info.pbsd.pbi_start_tvsec,
                cpu_ticks: curr_ticks,
            },
        );
        let cpu = match baseline.procs.get(&pid) {
            Some(prev) if prev.start_tvsec == info.pbsd.pbi_start_tvsec => {
                compute_macos_proc_cpu_pct(prev.cpu_ticks, curr_ticks, numer, denom, elapsed_ns)
            }
            _ => 0.0,
        };
        if cpu <= 0.0 && mem == 0 {
            continue;
        }
        let fallback = bsd_proc_name(&info.pbsd.pbi_name, &info.pbsd.pbi_comm)
            .unwrap_or_else(|| pid.to_string());
        candidates.push((pid as u32, cpu, mem, fallback));
    }

    rank_top_candidates(&mut candidates, limit);
    let entries = candidates
        .into_iter()
        .map(|(pid, cpu, mem, fallback)| {
            let name = get_proc_pidpath(pid as i32)
                .as_deref()
                .and_then(pidpath_basename)
                .unwrap_or(fallback);
            (name, pid, cpu, mem)
        })
        .collect();
    (
        entries,
        MacTopSample {
            taken_at: t1,
            procs: next_procs,
        },
    )
}

/// Read cumulative per-process physical disk I/O `(bytes_read, bytes_written)` via
/// `proc_pid_rusage(..., RUSAGE_INFO_V4, ...)`.
#[cfg(feature = "live")]
pub(crate) fn get_proc_disk_io(pid: i32) -> Option<(u64, u64)> {
    if pid < 0 {
        return None;
    }
    // SAFETY: `rusage_info_v4` is a plain C struct of integers/UUID bytes; zeroing is valid.
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is valid writable storage for `RUSAGE_INFO_V4`.
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            (&raw mut info).cast::<libc::rusage_info_t>(),
        )
    };
    (rc == 0).then_some((info.ri_diskio_bytesread, info.ri_diskio_byteswritten))
}

/// Raw per-process snapshot collected directly from macOS `libproc` for live monitoring.
#[cfg(feature = "live")]
#[derive(Debug, Clone)]
pub(crate) struct MacLiveProcRaw {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub status: u32,
    pub nice: i32,
    pub start_tvsec: u64,
    pub start_id: u64,
    pub cpu_time_ticks: u64,
    pub rss_bytes: u64,
    pub virt_bytes: u64,
    pub threads: u32,
    pub disk_io: Option<(u64, u64)>,
    pub name: String,
}

/// Enumerates all readable macOS processes via `PROC_PIDTASKALLINFO`, returning the
/// Mach timebase `(numer, denom)` alongside the rows.
#[cfg(feature = "live")]
pub(crate) fn list_live_procs() -> (Vec<MacLiveProcRaw>, u32, u32) {
    let (numer, denom) = mach_timebase();
    let pids = list_pids();
    let mut out = Vec::with_capacity(pids.len());
    for pid in pids {
        let Some(info) = get_proc_taskallinfo(pid) else {
            continue;
        };
        let name = bsd_proc_name(&info.pbsd.pbi_name, &info.pbsd.pbi_comm)
            .unwrap_or_else(|| pid.to_string());
        let start_id = info
            .pbsd
            .pbi_start_tvsec
            .saturating_mul(1_000_000)
            .saturating_add(info.pbsd.pbi_start_tvusec);
        let disk_io = get_proc_disk_io(pid);
        out.push(MacLiveProcRaw {
            pid: pid as u32,
            ppid: info.pbsd.pbi_ppid,
            uid: info.pbsd.pbi_uid,
            status: info.pbsd.pbi_status,
            nice: info.pbsd.pbi_nice,
            start_tvsec: info.pbsd.pbi_start_tvsec,
            start_id,
            cpu_time_ticks: info
                .ptinfo
                .pti_total_user
                .saturating_add(info.ptinfo.pti_total_system),
            rss_bytes: info.ptinfo.pti_resident_size,
            virt_bytes: info.ptinfo.pti_virtual_size,
            threads: info.ptinfo.pti_threadnum.max(0) as u32,
            disk_io,
            name,
        });
    }
    (out, numer, denom)
}

/// Returns the PID-reuse discriminator (process start time in microseconds) for `pid`.
#[cfg(feature = "live")]
pub(crate) fn get_proc_start_id(pid: i32) -> Option<u64> {
    let bsd = get_proc_bsdinfo(pid)?;
    Some(
        bsd.pbi_start_tvsec
            .saturating_mul(1_000_000)
            .saturating_add(bsd.pbi_start_tvusec),
    )
}

/// Raw on-demand per-process detail snapshot collected from macOS `libproc`, `sysctl`, and `proc_pid_rusage`.
#[cfg(feature = "live")]
#[derive(Debug, Clone)]
pub(crate) struct MacProcDetailRaw {
    pub pid: u32,
    pub ppid: u32,
    pub start_id: u64,
    pub pgid: Option<u32>,
    pub sid: Option<u32>,
    pub uid: u32,
    pub gid: u32,
    pub e_tdev: u32,
    pub priority: Option<i32>,
    pub nice: i32,
    pub exe: Option<String>,
    pub cwd: Option<String>,
    pub root: Option<String>,
    pub cmdline: Option<String>,
    pub env_count: Option<u32>,
    pub cpu_user_ms: Option<u64>,
    pub cpu_system_ms: Option<u64>,
    pub mem_peak_rss_bytes: Option<u64>,
    pub mem_phys_footprint_bytes: Option<u64>,
    pub minor_faults: Option<u64>,
    pub major_faults: Option<u64>,
    pub total_ctxt_switches: Option<u64>,
    pub io_read_bytes: Option<u64>,
    pub io_write_bytes: Option<u64>,
    pub io_wchar_bytes: Option<u64>,
    pub open_fds: Option<u32>,
    pub sockets: Vec<crate::live::ProcessSocket>,
    pub unix_sockets: Option<u32>,
    pub unix_socket_entries: Vec<crate::live::ProcessUnixSocket>,
    pub sockets_readable: Option<bool>,
}

#[cfg(feature = "live")]
#[repr(C)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: i64,
    fi_type: i32,
    fi_guardflags: u32,
}

#[cfg(feature = "live")]
#[repr(C)]
struct SockbufInfo {
    sbi_cc: u32,
    sbi_hiwat: u32,
    sbi_mbcnt: u32,
    sbi_mbmax: u32,
    sbi_lowat: u32,
    sbi_flags: i16,
    sbi_timeo: i16,
}

#[cfg(feature = "live")]
#[repr(C)]
#[derive(Clone, Copy)]
struct InV4Info {
    in4_tos: u8,
}

#[cfg(feature = "live")]
#[repr(C)]
#[derive(Clone, Copy)]
struct InV6Info {
    in6_hlim: u8,
    in6_cksum: i32,
    in6_ifindex: u16,
    in6_hops: i16,
}

#[cfg(feature = "live")]
#[repr(C)]
#[derive(Clone, Copy)]
struct InSockInfo {
    insi_fport: i32,
    insi_lport: i32,
    insi_gencnt: u64,
    insi_flags: u32,
    insi_flow: u32,
    insi_vflag: u8,
    insi_ip_ttl: u8,
    rfu_1: u32,
    insi_faddr: [u8; 16],
    insi_laddr: [u8; 16],
    insi_v4: InV4Info,
    insi_v6: InV6Info,
}

#[cfg(feature = "live")]
#[repr(C)]
#[derive(Clone, Copy)]
struct TcpSockInfo {
    tcpsi_ini: InSockInfo,
    tcpsi_state: i32,
    tcpsi_timer: [i32; 4],
    tcpsi_mss: i32,
    tcpsi_flags: u32,
    rfu_1: u32,
    tcpsi_tp: u64,
}

#[cfg(feature = "live")]
#[repr(C)]
#[derive(Clone, Copy)]
struct UnSockInfo {
    unsi_conn_so: u64,
    unsi_conn_pcb: u64,
    unsi_addr: [u8; 255],
    unsi_caddr: [u8; 255],
}

#[cfg(feature = "live")]
#[repr(C)]
union SocketProtoUnion {
    pri_in: InSockInfo,
    pri_tcp: TcpSockInfo,
    pri_un: UnSockInfo,
    raw: [u64; 66],
}

#[cfg(feature = "live")]
#[repr(C)]
struct SocketInfo {
    soi_stat: libc::vinfo_stat,
    soi_so: u64,
    soi_pcb: u64,
    soi_type: i32,
    soi_protocol: i32,
    soi_family: i32,
    soi_options: i16,
    soi_linger: i16,
    soi_state: i16,
    soi_qlen: i16,
    soi_incqlen: i16,
    soi_qlimit: i16,
    soi_timeo: i16,
    soi_error: u16,
    soi_oobmark: u32,
    soi_rcv: SockbufInfo,
    soi_snd: SockbufInfo,
    soi_kind: i32,
    rfu_1: u32,
    soi_proto: SocketProtoUnion,
}

#[cfg(feature = "live")]
#[repr(C)]
struct SocketFdInfo {
    pfi: ProcFileInfo,
    psi: SocketInfo,
}

#[cfg(feature = "live")]
fn vnode_path_to_string(vnode: &libc::vnode_info_path) -> Option<String> {
    let byte_len = std::mem::size_of_val(&vnode.vip_path);
    // SAFETY: `vip_path` is a contiguous `[[c_char; 32]; 32]` byte array of `byte_len` bytes.
    let bytes =
        unsafe { std::slice::from_raw_parts(vnode.vip_path.as_ptr().cast::<u8>(), byte_len) };
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

#[cfg(feature = "live")]
fn get_proc_vnode_paths(pid: i32) -> (Option<String>, Option<String>) {
    // SAFETY: `proc_vnodepathinfo` is a plain C struct; zero-initializing it is valid.
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
    // SAFETY: `info` points to writable storage of `expected` bytes.
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            (&raw mut info).cast::<c_void>(),
            expected,
        )
    };
    if ret != expected {
        return (None, None);
    }
    (
        vnode_path_to_string(&info.pvi_cdir),
        vnode_path_to_string(&info.pvi_rdir),
    )
}

#[cfg(feature = "live")]
type MacosProcFdsAndSockets = (
    Option<u32>,
    Vec<crate::live::ProcessSocket>,
    Option<u32>,
    Vec<crate::live::ProcessUnixSocket>,
    Option<bool>,
);

#[cfg(feature = "live")]
fn get_proc_fds_and_sockets(pid: i32) -> MacosProcFdsAndSockets {
    const MAX_FDS: usize = 65_536;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const SOCKINFO_UN: i32 = 3;

    // SAFETY: `__error()` returns a valid thread-local pointer to `errno` on Darwin.
    unsafe {
        *libc::__error() = 0;
    }
    // SAFETY: Passing a null buffer and size 0 asks `proc_pidinfo` for required buffer bytes.
    let needed = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, ptr::null_mut(), 0) };
    // SAFETY: `__error()` returns a valid thread-local pointer to `errno` on Darwin.
    let needed_err = unsafe { *libc::__error() };
    let needed_bytes = match crate::live::process::classify_macos_pidlistfds(needed, needed_err) {
        crate::live::process::MacosFdListResult::Error => {
            return (None, Vec::new(), None, Vec::new(), Some(false));
        }
        crate::live::process::MacosFdListResult::Empty => {
            return (Some(0), Vec::new(), Some(0), Vec::new(), Some(true));
        }
        crate::live::process::MacosFdListResult::Bytes(n) => n,
    };
    let entry_size = std::mem::size_of::<libc::proc_fdinfo>();
    if entry_size == 0 {
        return (None, Vec::new(), None, Vec::new(), Some(false));
    }
    let fd_count_est = (needed_bytes / entry_size).min(MAX_FDS);
    let cap = fd_count_est.saturating_add(16).min(MAX_FDS);
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(cap);
    let buf_bytes = (cap * entry_size) as libc::c_int;
    // SAFETY: `__error()` returns a valid thread-local pointer to `errno` on Darwin.
    unsafe {
        *libc::__error() = 0;
    }
    // SAFETY: `fds` has capacity for `cap` `proc_fdinfo` entries (`buf_bytes` writable bytes).
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast::<c_void>(),
            buf_bytes,
        )
    };
    // SAFETY: `__error()` returns a valid thread-local pointer to `errno` on Darwin.
    let got_err = unsafe { *libc::__error() };
    let got_bytes = match crate::live::process::classify_macos_pidlistfds(got, got_err) {
        crate::live::process::MacosFdListResult::Error => {
            return (
                Some(fd_count_est as u32),
                Vec::new(),
                None,
                Vec::new(),
                Some(false),
            );
        }
        crate::live::process::MacosFdListResult::Empty => {
            return (Some(0), Vec::new(), Some(0), Vec::new(), Some(true));
        }
        crate::live::process::MacosFdListResult::Bytes(n) => n,
    };
    let actual = (got_bytes / entry_size).min(cap);
    // SAFETY: `proc_pidinfo` wrote `actual` initialized `proc_fdinfo` entries.
    unsafe {
        fds.set_len(actual);
    }

    let mut sockets = Vec::new();
    let mut ip_handles = std::collections::HashSet::new();
    let mut unix_handles = std::collections::HashSet::new();
    let mut unix_entries = Vec::new();
    let sock_size = std::mem::size_of::<SocketFdInfo>() as libc::c_int;
    for fd in &fds {
        if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        // SAFETY: `SocketFdInfo` is a plain C struct; zero-initializing it is valid.
        let mut sinfo: SocketFdInfo = unsafe { std::mem::zeroed() };
        // SAFETY: `sinfo` is writable for `sock_size` bytes.
        let ret = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd.proc_fd,
                PROC_PIDFDSOCKETINFO,
                (&raw mut sinfo).cast::<c_void>(),
                sock_size,
            )
        };
        if ret != sock_size {
            continue;
        }
        match sinfo.psi.soi_kind {
            SOCKINFO_UN => {
                if unix_handles.insert(sinfo.psi.soi_so) {
                    // SAFETY: `soi_kind == SOCKINFO_UN` selects the `pri_un` union member.
                    let un = unsafe { sinfo.psi.soi_proto.pri_un };
                    if let Some(entry) = crate::live::process::decode_macos_unix_socket_fields(
                        sinfo.psi.soi_options,
                        sinfo.psi.soi_state,
                        un.unsi_conn_so,
                        un.unsi_conn_pcb,
                        &un.unsi_addr,
                        &un.unsi_caddr,
                    ) {
                        unix_entries.push(entry);
                    }
                }
            }
            SOCKINFO_TCP => {
                if ip_handles.insert(sinfo.psi.soi_so) {
                    // SAFETY: `soi_kind == SOCKINFO_TCP` selects the `pri_tcp` union member.
                    let tcp = unsafe { sinfo.psi.soi_proto.pri_tcp };
                    let ini = tcp.tcpsi_ini;
                    if let Some(mut sock) = crate::live::process::decode_macos_socket_fields(
                        sinfo.psi.soi_kind,
                        sinfo.psi.soi_family,
                        sinfo.psi.soi_protocol,
                        ini.insi_vflag,
                        ini.insi_lport,
                        ini.insi_fport,
                        ini.insi_laddr,
                        ini.insi_faddr,
                        tcp.tcpsi_state,
                    ) {
                        crate::live::process::apply_socket_queues(
                            &mut sock,
                            sinfo.psi.soi_rcv.sbi_cc,
                            sinfo.psi.soi_snd.sbi_cc,
                        );
                        sockets.push(sock);
                    }
                }
            }
            SOCKINFO_IN => {
                if ip_handles.insert(sinfo.psi.soi_so) {
                    // SAFETY: `soi_kind == SOCKINFO_IN` selects the `pri_in` union member.
                    let ini = unsafe { sinfo.psi.soi_proto.pri_in };
                    if let Some(mut sock) = crate::live::process::decode_macos_socket_fields(
                        sinfo.psi.soi_kind,
                        sinfo.psi.soi_family,
                        sinfo.psi.soi_protocol,
                        ini.insi_vflag,
                        ini.insi_lport,
                        ini.insi_fport,
                        ini.insi_laddr,
                        ini.insi_faddr,
                        0,
                    ) {
                        crate::live::process::apply_socket_queues(
                            &mut sock,
                            sinfo.psi.soi_rcv.sbi_cc,
                            sinfo.psi.soi_snd.sbi_cc,
                        );
                        sockets.push(sock);
                    }
                }
            }
            _ => {}
        }
    }
    crate::live::process::sort_and_dedup_sockets(&mut sockets);
    (
        Some(actual as u32),
        sockets,
        Some(unix_handles.len() as u32),
        crate::live::process::aggregate_unix_sockets(unix_entries),
        Some(true),
    )
}

#[cfg(feature = "live")]
fn read_proc_kern_procargs2(pid: i32) -> Option<Vec<u8>> {
    const MAX_PROCARGS_BYTES: usize = 256 * 1024;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut len: usize = 0;
    // SAFETY: Null `oldp` queries the required buffer size for `KERN_PROCARGS2`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            ptr::null_mut(),
            &raw mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len < 4 {
        return None;
    }
    let alloc = len.min(MAX_PROCARGS_BYTES);
    let mut buf = vec![0u8; alloc];
    let mut out_len = alloc;
    // SAFETY: `buf` holds `out_len` writable bytes for `sysctl`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut out_len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || out_len < 4 {
        return None;
    }
    buf.truncate(out_len.min(buf.len()));
    Some(buf)
}

#[cfg(feature = "live")]
fn get_proc_cmdline_and_env_count(pid: i32) -> (Option<String>, Option<u32>) {
    match read_proc_kern_procargs2(pid) {
        Some(buf) => crate::live::process::parse_macos_kern_procargs2(&buf),
        None => (None, None),
    }
}

/// Reads environment variables for a single macOS process via `KERN_PROCARGS2`, guarded against PID reuse.
#[cfg(feature = "live")]
pub(crate) fn inspect_proc_env_macos(
    pid: i32,
    expected_start_id: Option<u64>,
) -> Option<Vec<crate::live::ProcessEnvVar>> {
    if pid <= 0 {
        return None;
    }
    let start_id = get_proc_start_id(pid)?;
    if let Some(expected) = expected_start_id {
        if start_id != expected {
            return None;
        }
    }
    let buf = read_proc_kern_procargs2(pid)?;
    let vars = crate::live::process::parse_macos_kern_procargs2_env(&buf)?;
    if get_proc_start_id(pid) != Some(start_id) {
        return None;
    }
    Some(vars)
}

/// Inspects detailed live attributes for a single macOS process, guarding against PID reuse.
#[cfg(feature = "live")]
pub(crate) fn inspect_proc_macos(
    pid: i32,
    expected_start_id: Option<u64>,
) -> Option<MacProcDetailRaw> {
    if pid <= 0 {
        return None;
    }
    let info = get_proc_taskallinfo(pid)?;
    let start_id = info
        .pbsd
        .pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(info.pbsd.pbi_start_tvusec);
    if let Some(expected) = expected_start_id {
        if start_id != expected {
            return None;
        }
    }
    let (numer, denom) = mach_timebase();
    let ticks_to_ms = |ticks: u64| -> u64 {
        ((u128::from(ticks) * u128::from(numer)) / (u128::from(denom.max(1)) * 1_000_000)) as u64
    };
    let exe = get_proc_pidpath(pid);
    let (cwd, root) = get_proc_vnode_paths(pid);
    let (cmdline, env_count) = get_proc_cmdline_and_env_count(pid);
    let (open_fds, sockets, unix_sockets, unix_socket_entries, sockets_readable) =
        get_proc_fds_and_sockets(pid);
    // SAFETY: `getsid` accepts a plain integer PID and returns -1 on failure.
    let sid_raw = unsafe { libc::getsid(pid) };
    let sid = (sid_raw >= 0).then_some(sid_raw as u32);
    let pgid = (info.pbsd.pbi_pgid > 0).then_some(info.pbsd.pbi_pgid);

    // SAFETY: `rusage_info_v4` is a plain C struct; zero-initializing it is valid.
    let mut rusage: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: `rusage` points to valid writable storage for `RUSAGE_INFO_V4`.
    let rusage_ok = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            (&raw mut rusage).cast::<libc::rusage_info_t>(),
        )
    } == 0;

    // Re-verify start identity after reading auxiliary fields to prevent mixed PID-reuse data.
    if get_proc_start_id(pid) != Some(start_id) {
        return None;
    }

    Some(MacProcDetailRaw {
        pid: pid as u32,
        ppid: info.pbsd.pbi_ppid,
        start_id,
        pgid,
        sid,
        uid: info.pbsd.pbi_uid,
        gid: info.pbsd.pbi_gid,
        e_tdev: info.pbsd.e_tdev,
        priority: Some(info.ptinfo.pti_priority),
        nice: info.pbsd.pbi_nice,
        exe,
        cwd,
        root,
        cmdline,
        env_count,
        cpu_user_ms: Some(ticks_to_ms(info.ptinfo.pti_total_user)),
        cpu_system_ms: Some(ticks_to_ms(info.ptinfo.pti_total_system)),
        mem_peak_rss_bytes: rusage_ok.then_some(rusage.ri_lifetime_max_phys_footprint),
        mem_phys_footprint_bytes: rusage_ok.then_some(rusage.ri_phys_footprint),
        minor_faults: Some(info.ptinfo.pti_faults.max(0) as u64),
        major_faults: Some(info.ptinfo.pti_pageins.max(0) as u64),
        total_ctxt_switches: Some(info.ptinfo.pti_csw.max(0) as u64),
        io_read_bytes: rusage_ok.then_some(rusage.ri_diskio_bytesread),
        io_write_bytes: rusage_ok.then_some(rusage.ri_diskio_byteswritten),
        io_wchar_bytes: rusage_ok.then_some(rusage.ri_logical_writes),
        open_fds,
        sockets,
        unix_sockets,
        unix_socket_entries,
        sockets_readable,
    })
}

/// Returns total physical RAM in bytes on macOS via `sysctl hw.memsize`.
#[cfg(feature = "live")]
pub(crate) fn total_mem_bytes() -> u64 {
    let mut mem: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let name = c"hw.memsize";
    // SAFETY: `mem` is writable for `len` bytes and `name` is a valid NUL-terminated C string.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut mem).cast::<c_void>(),
            &raw mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        mem
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_darwin_notify_state_unposted_key_never_reports_off() {
        let val = read_darwin_notify_state(c"com.l1a.retch_sysinfo.nonexistent_test_key");
        assert_eq!(val, Some(0));
        assert_eq!(
            crate::bluetooth::parse_macos_bluetooth_notify_power(val, val),
            None
        );
    }

    #[test]
    fn test_live_macos_bluetooth_detection_matches_notify_state() {
        let live = crate::bluetooth::detect_bluetooth();
        if let Some(ref s) = live {
            assert!(!s.is_empty());
            match get_bluetooth_notify_power() {
                Some(true) => assert!(s.starts_with("On ("), "expected 'On (...)', got: {s}"),
                Some(false) => assert!(s.starts_with("Off ("), "expected 'Off (...)', got: {s}"),
                None => {}
            }
        }
    }

    #[test]
    fn test_parse_ipconfig_ssid() {
        let normal = "  SSID : MyNetwork\n  BSSID : aa:bb:cc:dd:ee:ff\n";
        assert_eq!(parse_ipconfig_ssid(normal), Some("MyNetwork".to_string()));

        // macOS 10.15+ redacts SSID when Location Services is not granted
        let redacted = "  BSSID : <redacted>\n  SSID : <redacted>\n";
        assert_eq!(parse_ipconfig_ssid(redacted), None);

        // SSID with spaces must be preserved
        let spaces = "  SSID : My Home Network\n";
        assert_eq!(
            parse_ipconfig_ssid(spaces),
            Some("My Home Network".to_string())
        );

        let empty_value = "  SSID : \n";
        assert_eq!(parse_ipconfig_ssid(empty_value), None);

        let no_ssid = "  BSSID : aa:bb:cc:dd:ee:ff\n  Channel : 149\n";
        assert_eq!(parse_ipconfig_ssid(no_ssid), None);
    }

    #[test]
    fn test_parse_apple_silicon_firmware() {
        // Verbatim from Apple M3 Pro: IODeviceTree:/chosen
        assert_eq!(
            parse_apple_silicon_firmware("mBoot-20457.41.3"),
            (
                Some("mBoot 20457.41.3".to_string()),
                Some("mBoot".to_string())
            )
        );
        assert_eq!(
            parse_apple_silicon_firmware("iBoot-10151.140.19"),
            (
                Some("iBoot 10151.140.19".to_string()),
                Some("iBoot".to_string())
            )
        );
        assert_eq!(parse_apple_silicon_firmware("  "), (None, None));
    }

    #[test]
    fn test_parse_sgx_max_freq_mhz_and_format_gpu() {
        // Last two 8-byte entries from Apple M3 Pro IODeviceTree:/arm-io/sgx `perf-states`:
        // 0x4a076a80 = 1_242_000_000 Hz (1242 MHz), 0x52412100 = 1_380_000_000 Hz (1380 MHz).
        let bytes: [u8; 16] = [
            0x80, 0x6a, 0x07, 0x4a, 0xc0, 0x03, 0x00, 0x00, 0x00, 0x21, 0x41, 0x52, 0xc0, 0x03,
            0x00, 0x00,
        ];
        let mhz = parse_sgx_max_freq_mhz(&bytes);
        assert_eq!(mhz, Some(1380));
        let info = crate::gpu::GpuInfo {
            name: "Apple M3 Pro".to_string(),
            vram_bytes: None,
            cores: Some(18),
            clock_mhz: mhz.and_then(|m| u32::try_from(m).ok()),
            gpu_type: Some("Integrated".to_string()),
        };
        assert_eq!(
            info.format(),
            "Apple M3 Pro (18 cores, 1.38 GHz) [Integrated]"
        );
    }

    #[test]
    fn test_format_macos_display() {
        // Primary external 4K monitor scaled 2x (UI 1920x1080) on macOS arm64
        assert_eq!(
            format_macos_display(
                "LG HDR 4K",
                3840,
                2160,
                1920,
                1080,
                Some(32),
                60.0,
                false,
                true,
                true,
                true,
            ),
            "LG HDR 4K (3840x2160 @ 2x in 32\", 60Hz) [External, HDR] *"
        );
        // Single built-in Retina display
        assert_eq!(
            format_macos_display(
                "Color LCD",
                3024,
                1964,
                1512,
                982,
                Some(14),
                120.0,
                true,
                true,
                true,
                false,
            ),
            "Color LCD (3024x1964 @ 2x in 14\", 120Hz) [Built-in, HDR]"
        );
    }

    #[test]
    fn test_parse_iomfb_q32_refresh_hz() {
        assert_eq!(parse_iomfb_q32_refresh_hz(35_785_667), 120.0);
        assert_eq!(parse_iomfb_q32_refresh_hz(71_582_788), 60.0);
        assert_eq!(parse_iomfb_q32_refresh_hz(0), 0.0);
        // Implausibly fast or slow refresh rates are suppressed.
        assert_eq!(parse_iomfb_q32_refresh_hz(1_000_000), 0.0);
        assert_eq!(parse_iomfb_q32_refresh_hz(1_000_000_000), 0.0);
    }

    #[test]
    fn test_format_iomfb_fallback_displays() {
        let builtin = IoMfbDisplay {
            width: Some(3024),
            height: Some(1964),
            refresh_hz: 120.0,
            external: false,
            ..Default::default()
        };
        let lg_a = IoMfbDisplay {
            product_name: Some("LG HDR 4K".to_string()),
            width: Some(3840),
            height: Some(2160),
            diagonal_in: Some(32),
            refresh_hz: 60.0,
            has_edid_attrs: true,
            external: true,
            hdr: true,
            ..Default::default()
        };
        let lg_b = lg_a.clone();
        let disconnected_ext = IoMfbDisplay {
            width: Some(3840),
            height: Some(2160),
            has_edid_attrs: false,
            external: true,
            ..Default::default()
        };

        // Clamshell closed with connected externals omits built-in and disconnected controllers.
        assert_eq!(
            format_iomfb_fallback_displays(
                &[
                    builtin.clone(),
                    lg_a.clone(),
                    lg_b,
                    disconnected_ext.clone()
                ],
                true,
            ),
            vec![
                "LG HDR 4K (3840x2160 in 32\", 60Hz) [External, HDR]".to_string(),
                "LG HDR 4K (3840x2160 in 32\", 60Hz) [External, HDR]".to_string(),
            ]
        );

        // Clamshell open keeps both built-in and connected external.
        assert_eq!(
            format_iomfb_fallback_displays(&[builtin.clone(), lg_a], false),
            vec![
                "Color LCD (3024x1964 @ 120Hz) [Built-in]".to_string(),
                "LG HDR 4K (3840x2160 in 32\", 60Hz) [External, HDR]".to_string(),
            ]
        );

        // Clamshell closed with no connected externals keeps built-in.
        assert_eq!(
            format_iomfb_fallback_displays(&[builtin, disconnected_ext.clone()], true),
            vec!["Color LCD (3024x1964 @ 120Hz) [Built-in]".to_string()]
        );

        // Disconnected external controllers alone yield no fabricated displays.
        assert!(format_iomfb_fallback_displays(&[disconnected_ext], false).is_empty());
        assert!(format_iomfb_fallback_displays(&[], false).is_empty());
    }

    #[test]
    fn test_format_macos_cursor_and_fonts() {
        assert_eq!(
            format_macos_cursor(None, None, None),
            "Fill - Black, Outline - White (32px)"
        );
        assert_eq!(
            format_macos_cursor(Some((1.0, 0.0, 0.0)), Some((0.0, 0.0, 0.0)), Some(2.0)),
            "Fill - #FF0000, Outline - Black (64px)"
        );
        assert_eq!(
            format_macos_fonts(Some(".AppleSystemUIFont"), Some("Helvetica")),
            ".AppleSystemUIFont [System], Helvetica [User]"
        );
    }

    #[test]
    fn test_format_macos_wifi() {
        // Redacted SSID on macOS Apple Silicon: 802.11ax (6), 5 GHz (2) ch 149 80MHz (3), WPA3 Personal (11), -58 dBm (84%), 576 Mbps
        assert_eq!(
            format_macos_wifi(None, 6, 2, 149, 3, 11, -58, Some(576)),
            Some(
                "Connected (802.11ax (Wi-Fi 6), 5 GHz ch 149 80MHz, WPA3 Personal, -58 dBm / 84%, ↑576 Mbps)"
                    .to_string()
            )
        );
        // With known SSID and unknown width
        assert_eq!(
            format_macos_wifi(Some("HomeNet"), 6, 2, 36, 0, 11, -50, Some(1200)),
            Some(
                "HomeNet (802.11ax (Wi-Fi 6), 5 GHz ch 36, WPA3 Personal, -50 dBm / 100%, ↑1200 Mbps)"
                    .to_string()
            )
        );
        // Disconnected
        assert_eq!(format_macos_wifi(None, 0, 0, 0, 0, -1, 0, None), None);
        assert_eq!(cw_channel_width_mhz(4), Some(160));
        assert_eq!(cw_channel_width_mhz(5), Some(320));
        assert_eq!(cw_channel_width_mhz(0), None);
        assert_eq!(cw_phy_standard_short(6), Some("802.11ax"));
        assert_eq!(cw_phy_standard_short(7), Some("802.11be"));
        assert_eq!(cw_band_channel_to_freq_mhz(1, 6), Some(2437));
        assert_eq!(cw_band_channel_to_freq_mhz(2, 149), Some(5745));
        assert_eq!(cw_band_channel_to_freq_mhz(3, 37), Some(6135));
        assert_eq!(cw_band_channel_to_freq_mhz(0, 37), None);
    }

    #[test]
    fn test_compute_macos_proc_cpu_pct() {
        // Apple Silicon timebase 125/3: 6_000_000 ticks = 250_000_000 ns (25% over 1s).
        let pct_arm = compute_macos_proc_cpu_pct(1_000_000, 7_000_000, 125, 3, 1_000_000_000.0);
        assert!((pct_arm - 25.0).abs() < 1e-4, "got {pct_arm}");

        // Intel 1/1 timebase: 50_000_000 ticks = 50 ms over 200 ms = 25%.
        let pct_x86 = compute_macos_proc_cpu_pct(0, 50_000_000, 1, 1, 200_000_000.0);
        assert!((pct_x86 - 25.0).abs() < 1e-4, "got {pct_x86}");

        // Multi-core load can exceed 100% (e.g. 200% on 2 full cores).
        let pct_multi = compute_macos_proc_cpu_pct(0, 400_000_000, 1, 1, 200_000_000.0);
        assert!((pct_multi - 200.0).abs() < 1e-4, "got {pct_multi}");

        // Degenerate / guard inputs must safely return 0.0 instead of NaN/Inf.
        assert_eq!(compute_macos_proc_cpu_pct(100, 50, 1, 1, 1000.0), 0.0);
        assert_eq!(compute_macos_proc_cpu_pct(0, 100, 1, 0, 1000.0), 0.0);
        assert_eq!(compute_macos_proc_cpu_pct(0, 100, 1, 1, 0.0), 0.0);
        assert_eq!(compute_macos_proc_cpu_pct(0, 100, 1, 1, f64::NAN), 0.0);
    }

    #[test]
    fn test_bsd_proc_name_and_pidpath_basename() {
        fn c_buf<const N: usize>(s: &[u8]) -> [libc::c_char; N] {
            let mut buf = [0 as libc::c_char; N];
            for (dst, &b) in buf.iter_mut().zip(s.iter()) {
                *dst = b as libc::c_char;
            }
            buf
        }

        let name = c_buf::<32>(b"Antigravity Helper\0trailing");
        let comm = c_buf::<16>(b"Antigravity Hel");
        assert_eq!(
            bsd_proc_name(&name, &comm).as_deref(),
            Some("Antigravity Helper")
        );

        let empty_name = [0 as libc::c_char; 32];
        let short_comm = c_buf::<16>(b"zsh");
        assert_eq!(
            bsd_proc_name(&empty_name, &short_comm).as_deref(),
            Some("zsh")
        );

        let empty_comm = [0 as libc::c_char; 16];
        assert_eq!(bsd_proc_name(&empty_name, &empty_comm), None);

        assert_eq!(
            pidpath_basename("/Applications/Ghostty.app/Contents/MacOS/ghostty").as_deref(),
            Some("ghostty")
        );
        assert_eq!(pidpath_basename(""), None);
        assert_eq!(pidpath_basename("/"), None);
    }

    #[test]
    fn test_proc_ancestors_with() {
        let mut table = std::collections::HashMap::new();
        table.insert(500u32, ("retch".to_string(), 400u32));
        table.insert(400u32, ("zsh".to_string(), 300u32));
        table.insert(300u32, ("Ghostty".to_string(), 1u32));
        table.insert(1u32, ("launchd".to_string(), 0u32));

        let chain = proc_ancestors_with(500, 16, |pid| table.get(&pid).cloned());
        assert_eq!(
            chain,
            vec![
                (500, "retch".to_string()),
                (400, "zsh".to_string()),
                (300, "Ghostty".to_string()),
                (1, "launchd".to_string()),
            ]
        );

        // Respects max cap
        let capped = proc_ancestors_with(500, 2, |pid| table.get(&pid).cloned());
        assert_eq!(capped.len(), 2);

        // Missing PID stops cleanly
        let partial =
            proc_ancestors_with(500, 16, |pid| (pid == 500).then(|| ("retch".into(), 999)));
        assert_eq!(partial, vec![(500, "retch".to_string())]);

        // Self-parent and cycle guards prevent infinite loops
        let self_loop = proc_ancestors_with(10, 16, |_| Some(("self".into(), 10)));
        assert_eq!(self_loop, vec![(10, "self".to_string())]);
        let mut cyc = std::collections::HashMap::new();
        cyc.insert(10u32, ("a".to_string(), 20u32));
        cyc.insert(20u32, ("b".to_string(), 10u32));
        assert_eq!(
            proc_ancestors_with(10, 16, |pid| cyc.get(&pid).cloned()).len(),
            2
        );
    }

    #[test]
    fn test_rank_top_candidates() {
        let mut candidates = vec![
            (300u32, 5.0_f32, 100, "worker".to_string()),
            (200u32, 12.5_f32, 2_000, "chrome".to_string()),
            (100u32, 12.5_f32, 2_000, "firefox".to_string()),
            (400u32, 12.5_f32, 5_000, "rustc".to_string()),
            (500u32, 42.0_f32, 10, "cargo".to_string()),
        ];
        rank_top_candidates(&mut candidates, 3);
        let ordered: Vec<u32> = candidates.iter().map(|c| c.0).collect();
        assert_eq!(ordered, vec![500, 400, 100]);
    }

    #[test]
    fn test_sanitize_pids_preserves_kernel_task() {
        let mut with_padding = vec![42, 1, 0, 0, 0];
        sanitize_pids(&mut with_padding, 3);
        assert_eq!(with_padding, vec![42, 1, 0]);

        let mut with_negative = vec![10, -1, 0];
        sanitize_pids(&mut with_negative, 3);
        assert_eq!(with_negative, vec![10, 0]);

        let mut overshot = vec![7, 0];
        sanitize_pids(&mut overshot, 99);
        assert_eq!(overshot, vec![7, 0]);
    }

    #[test]
    fn test_live_macos_libproc_process_count_and_top() {
        let pids = list_pids();
        assert!(
            pids.contains(&0),
            "expected live macOS pid list to include kernel_task (PID 0)"
        );
        let count = process_count();
        assert!(count > 0, "expected live macOS process count > 0");

        let own = std::process::id();
        let base = sample_top_baseline(own);
        assert!(
            !base.procs.is_empty(),
            "expected readable macOS processes in baseline snapshot"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (top, next_base) = finish_top_sample_with_next(&base, own, 3);
        assert!(
            !top.is_empty() && top.len() <= 3,
            "unexpected top count: {top:?}"
        );
        assert!(top.iter().all(|(_, pid, _, _)| *pid != own));
        assert!(
            !next_base.procs.is_empty(),
            "expected follow-up baseline processes"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (top2, _) = finish_top_sample_with_next(&next_base, own, 3);
        assert!(
            !top2.is_empty() && top2.len() <= 3,
            "unexpected second top count: {top2:?}"
        );
    }

    #[test]
    fn test_live_macos_ane_detection_and_ioreport_ticks() {
        let ane = get_macos_ane();
        if let Some(cores_opt) = ane {
            if let Some(cores) = cores_opt {
                assert!(cores > 0, "expected positive ANE core count");
            }
            if let Some(t1) = sample_macos_ane_ticks() {
                assert!(t1.total_ticks > 0, "expected non-zero ANE total ticks");
                assert!(t1.active_ticks <= t1.total_ticks);
                std::thread::sleep(std::time::Duration::from_millis(25));
                let t2 = sample_macos_ane_ticks().expect("second ANE sample");
                assert!(
                    t2.total_ticks >= t1.total_ticks,
                    "expected monotonic ANE total_ticks: {t1:?} -> {t2:?}"
                );
                assert!(
                    t2.active_ticks >= t1.active_ticks,
                    "expected monotonic ANE active_ticks: {t1:?} -> {t2:?}"
                );
            }
        }
    }

    #[test]
    fn test_smc_struct_layout() {
        assert_eq!(std::mem::size_of::<SmcKeyData>(), 80);
        assert_eq!(std::mem::offset_of!(SmcKeyData, key), 0);
        assert_eq!(std::mem::offset_of!(SmcKeyData, vers), 4);
        assert_eq!(std::mem::offset_of!(SmcKeyData, p_limit_data), 12);
        assert_eq!(std::mem::offset_of!(SmcKeyData, key_info), 28);
        assert_eq!(std::mem::offset_of!(SmcKeyData, result), 40);
        assert_eq!(std::mem::offset_of!(SmcKeyData, status), 41);
        assert_eq!(std::mem::offset_of!(SmcKeyData, data8), 42);
        assert_eq!(std::mem::offset_of!(SmcKeyData, data32), 44);
        assert_eq!(std::mem::offset_of!(SmcKeyData, bytes), 48);
    }

    #[test]
    fn test_parse_smc_numeric_and_fan_name() {
        assert_eq!(smc_fourcc("FNum"), Some(0x464E_756D));
        assert_eq!(smc_fourcc("F0"), None);

        let f_bytes = 2.5f32.to_le_bytes();
        assert!((parse_smc_numeric(*b"flt ", 4, &f_bytes).unwrap() - 2.5).abs() < 1e-6);
        assert_eq!(
            parse_smc_numeric(*b"flt ", 4, &f32::NAN.to_le_bytes()),
            None
        );
        assert_eq!(parse_smc_numeric(*b"fpe2", 2, &[0x10, 0x00]), Some(1024.0));
        assert_eq!(parse_smc_numeric(*b"sp78", 2, &[0x28, 0x80]), Some(40.5));
        assert_eq!(parse_smc_numeric(*b"sp87", 2, &[0x02, 0x40]), Some(4.5));
        assert_eq!(parse_smc_numeric(*b"ui8 ", 1, &[2]), Some(2.0));
        assert_eq!(parse_smc_numeric(*b"ui16", 2, &[0x01, 0x00]), Some(256.0));
        assert_eq!(
            parse_smc_numeric(*b"ui32", 4, &[0x00, 0x00, 0x09, 0x78]),
            Some(2424.0)
        );
        assert_eq!(parse_smc_numeric(*b"flt ", 4, &[0x00, 0x00]), None);

        let mut fds = [0u8; 16];
        fds[4..11].copy_from_slice(b"LeftFan");
        assert_eq!(
            parse_smc_fan_name(*b"fds ", 16, &fds).as_deref(),
            Some("LeftFan")
        );
        assert_eq!(
            parse_smc_fan_name(*b"ch8*", 8, b"Right\0\0\0").as_deref(),
            Some("Right")
        );
        assert_eq!(parse_smc_fan_name(*b"fds ", 16, &[0u8; 16]), None);
    }

    #[test]
    fn test_parse_pmgr_voltage_states_and_range() {
        fn encode_states(mhz: &[u64]) -> Vec<u8> {
            let mut out = Vec::with_capacity(mhz.len() * 8);
            for &m in mhz {
                let hz = (m * 1_000_000) as u32;
                out.extend_from_slice(&hz.to_le_bytes());
                out.extend_from_slice(&900u32.to_le_bytes());
            }
            out
        }

        let e_raw = encode_states(&[0, 744, 1044, 2748]);
        let p_raw = encode_states(&[696, 1884, 4056]);
        let gpu_raw = encode_states(&[0, 338, 924, 1380]);

        let e = parse_pmgr_voltage_states_mhz(&e_raw);
        let p = parse_pmgr_voltage_states_mhz(&p_raw);
        let g = parse_pmgr_voltage_states_mhz(&gpu_raw);
        assert_eq!(e, vec![744, 1044, 2748]);
        assert_eq!(p, vec![696, 1884, 4056]);
        assert_eq!(g, vec![338, 924, 1380]);
        assert_eq!(
            apple_silicon_cpu_freq_range_khz(&e, &p),
            Some((696_000, 4_056_000))
        );
        assert_eq!(apple_silicon_cpu_freq_range_khz(&[], &[]), None);
        assert_eq!(apple_silicon_cpu_freq_range_khz(&[1000], &[1000]), None);
    }

    #[test]
    fn test_compute_weighted_pstate_mhz_and_natural_order() {
        assert!(natural_channel_key("PCPU2") < natural_channel_key("PCPU10"));
        assert!(natural_channel_key("ECPU0") < natural_channel_key("ECPU5"));

        let e_freqs = [744, 1044, 1476, 2004, 2268, 2448, 2640, 2748];
        let prev = vec![
            ("IDLE".to_string(), 1000),
            ("V0P7".to_string(), 100),
            ("V1P6".to_string(), 100),
            ("V2P5".to_string(), 0),
        ];
        let curr = vec![
            ("IDLE".to_string(), 2000),
            ("V0P7".to_string(), 200),
            ("V1P6".to_string(), 200),
            ("V2P5".to_string(), 0),
        ];
        assert_eq!(
            compute_weighted_pstate_mhz(&prev, &curr, &e_freqs, false),
            Some(894)
        );

        // 100% idle CPU returns lowest active frequency; 100% OFF GPU returns 0.
        let gpu_prev = vec![("OFF".to_string(), 10), ("P1".to_string(), 0)];
        let gpu_curr = vec![("OFF".to_string(), 50), ("P1".to_string(), 0)];
        assert_eq!(
            compute_weighted_pstate_mhz(&gpu_prev, &gpu_curr, &[338, 618], true),
            Some(0)
        );
        let cpu_idle_prev = vec![("IDLE".to_string(), 10), ("V0P7".to_string(), 0)];
        let cpu_idle_curr = vec![("IDLE".to_string(), 50), ("V0P7".to_string(), 0)];
        assert_eq!(
            compute_weighted_pstate_mhz(&cpu_idle_prev, &cpu_idle_curr, &e_freqs, false),
            Some(744)
        );

        // Zero elapsed ticks returns None.
        assert_eq!(
            compute_weighted_pstate_mhz(&gpu_prev, &gpu_prev, &[338, 618], true),
            None
        );
    }

    #[cfg(feature = "live")]
    #[test]
    fn test_live_macos_smc_ioreport_and_rusage() {
        assert!(
            get_proc_disk_io(std::process::id() as i32).is_some(),
            "expected proc_pid_rusage to succeed for current process"
        );
        if let Some(mut smc) = MacSmcConnection::open() {
            for fan in smc.sample_fans() {
                assert_eq!(fan.chip, "AppleSMC");
                assert!(!fan.label.is_empty());
                assert!(fan.rpm <= 30_000);
            }
            for pwr in smc.sample_power() {
                assert_eq!(pwr.source, "AppleSMC");
                assert!(pwr.watts.is_finite() && pwr.watts >= 0.0);
            }
        }
        if let Some(mut sampler) = MacCpuFreqSampler::open() {
            let clusters = get_apple_silicon_cpu_clusters();
            let mut kinds = Vec::with_capacity(clusters.len());
            for (_, c) in &clusters {
                kinds.push(if c.eq_ignore_ascii_case("P") {
                    crate::live::CoreKind::Performance
                } else {
                    crate::live::CoreKind::Efficiency
                });
            }
            if !kinds.is_empty() {
                let first = sampler.sample_core_freqs(&kinds);
                assert_eq!(first.len(), kinds.len());
                std::thread::sleep(std::time::Duration::from_millis(25));
                let second = sampler.sample_core_freqs(&kinds);
                assert_eq!(second.len(), kinds.len());
                let e_max = second
                    .iter()
                    .zip(&kinds)
                    .filter(|(_, k)| **k == crate::live::CoreKind::Efficiency)
                    .filter_map(|(f, _)| *f)
                    .max();
                if let Some(max_e) = e_max {
                    assert!(max_e <= 3_500, "unexpected E-core MHz: {max_e}");
                }
            }
        }
    }

    #[cfg(feature = "live")]
    #[test]
    fn macos_socket_fdinfo_layout_matches_xnu_abi() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<ProcFileInfo>(), 24);
        assert_eq!(size_of::<SockbufInfo>(), 24);
        assert_eq!(size_of::<InSockInfo>(), 80);
        assert_eq!(size_of::<TcpSockInfo>(), 120);
        assert_eq!(size_of::<UnSockInfo>(), 528);
        assert_eq!(size_of::<SocketInfo>(), 768);
        assert_eq!(size_of::<SocketFdInfo>(), 792);
        assert_eq!(offset_of!(SocketFdInfo, psi), 24);
        assert_eq!(offset_of!(SocketInfo, soi_so), 136);
        assert_eq!(offset_of!(SocketInfo, soi_family), 160);
        assert_eq!(offset_of!(SocketInfo, soi_options), 164);
        assert_eq!(offset_of!(SocketInfo, soi_state), 168);
        assert_eq!(offset_of!(SocketInfo, soi_kind), 232);
        assert_eq!(offset_of!(SocketInfo, soi_proto), 240);
        assert_eq!(offset_of!(InSockInfo, insi_vflag), 24);
        assert_eq!(offset_of!(InSockInfo, insi_faddr), 32);
        assert_eq!(offset_of!(InSockInfo, insi_laddr), 48);
        assert_eq!(offset_of!(TcpSockInfo, tcpsi_state), 80);
        assert_eq!(offset_of!(UnSockInfo, unsi_conn_so), 0);
        assert_eq!(offset_of!(UnSockInfo, unsi_conn_pcb), 8);
        assert_eq!(offset_of!(UnSockInfo, unsi_addr), 16);
        assert_eq!(offset_of!(UnSockInfo, unsi_caddr), 271);
    }
}
