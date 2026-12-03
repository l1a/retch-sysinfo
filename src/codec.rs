// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Hardware video decode/encode codec capability detection.
//!
//! Uses runtime library loading via [`crate::gpu_api::dl`] rather than hard
//! linking so binaries never depend on media acceleration frameworks being installed:
//! - Linux: `libva.so.2` + `libva-drm.so.2` over `/dev/dri/renderD*`
//! - macOS: `/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox`
//! - Windows: `mfplat.dll` + `ole32.dll` (`MFTEnumEx` with `MFT_ENUM_FLAG_HARDWARE`)

/// Preferred display ordering for recognized hardware video codec families.
pub const CODEC_ORDER: &[&str] = &[
    "H.264", "HEVC", "VP8", "VP9", "AV1", "VVC", "ProRes", "MPEG-2", "MJPEG",
];

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodecDir {
    Decode,
    Encode,
}

/// Maps a VA-API `VAProfile` integer from `<va/va.h>` to its codec family name.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn va_profile_family(profile: i32) -> Option<&'static str> {
    match profile {
        0 | 1 => Some("MPEG-2"), // VAProfileMPEG2Simple / Main
        5 | 6 | 7 | 13 | 15 | 16 | 36 => Some("H.264"), // ConstrainedBaseline..High / Multiview / Stereo
        12 => Some("MJPEG"),                            // VAProfileJPEGBaseline
        14 => Some("VP8"),                              // VAProfileVP8Version0_3
        17 | 18 | 23..=31 | 34 => Some("HEVC"),         // VAProfileHEVCMain..SccMain444_10
        19..=22 => Some("VP9"),                         // VAProfileVP9Profile0..3
        32 | 33 => Some("AV1"),                         // VAProfileAV1Profile0 / Profile1
        37 | 38 => Some("VVC"),                         // VAProfileVVCMain10 / MultilayerMain10
        _ => None,
    }
}

/// Maps a VA-API `VAEntrypoint` integer from `<va/va.h>` to decode vs encode capability.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn va_entrypoint_kind(entrypoint: i32) -> Option<CodecDir> {
    match entrypoint {
        1 => Some(CodecDir::Decode),     // VAEntrypointVLD
        6..=8 => Some(CodecDir::Encode), // EncSlice / EncPicture / EncSliceLP
        _ => None,
    }
}

/// Maps an Apple CoreMedia / VideoToolbox FourCC (`CMVideoCodecType`) to a codec family name.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn fourcc_codec_family(fourcc: u32) -> Option<&'static str> {
    match &fourcc.to_be_bytes() {
        b"avc1" => Some("H.264"),
        b"hvc1" | b"hev1" => Some("HEVC"),
        b"vp09" => Some("VP9"),
        b"av01" => Some("AV1"),
        b"apch" | b"apcn" | b"apcs" | b"apco" | b"ap4h" | b"ap4x" => Some("ProRes"),
        _ => None,
    }
}

fn sort_unique_codecs<'a>(codecs: &[&'a str]) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    for &c in codecs {
        if !c.is_empty() && !out.contains(&c) {
            out.push(c);
        }
    }
    out.sort_by(|a, b| {
        let ra = CODEC_ORDER.iter().position(|k| k == a);
        let rb = CODEC_ORDER.iter().position(|k| k == b);
        match (ra, rb) {
            (Some(ia), Some(ib)) => ia.cmp(&ib),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.cmp(b),
        }
    });
    out
}

/// Formats sorted, deduplicated decoder and encoder codec lists into a single summary string.
pub fn format_codecs(decoders: &[&str], encoders: &[&str]) -> Option<String> {
    let dec = sort_unique_codecs(decoders);
    let enc = sort_unique_codecs(encoders);
    match (dec.is_empty(), enc.is_empty()) {
        (false, false) => Some(format!(
            "Decode: {} | Encode: {}",
            dec.join(", "),
            enc.join(", ")
        )),
        (false, true) => Some(format!("Decode: {}", dec.join(", "))),
        (true, false) => Some(format!("Encode: {}", enc.join(", "))),
        (true, true) => None,
    }
}

#[cfg(target_os = "linux")]
mod linux_va {
    use super::{format_codecs, va_entrypoint_kind, va_profile_family, CodecDir};
    use crate::gpu_api::dl;
    use std::ffi::{c_char, c_int, c_void, CString};

    type VADisplay = *mut c_void;
    type VAStatus = c_int;
    type VAProfile = c_int;
    type VAEntrypoint = c_int;
    type VAMessageCallback = unsafe extern "C" fn(*mut c_void, *const c_char);

    const VA_STATUS_SUCCESS: VAStatus = 0;

    unsafe extern "C" fn noop_va_msg(_ctx: *mut c_void, _msg: *const c_char) {}

    fn render_nodes() -> Vec<String> {
        let Ok(entries) = std::fs::read_dir("/dev/dri") else {
            return Vec::new();
        };
        let mut nodes: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with("renderD")
                    .then(|| format!("/dev/dri/{name}"))
            })
            .collect();
        nodes.sort();
        nodes
    }

    pub fn detect() -> Option<String> {
        let libva = dl::open(c"libva.so.2")?;
        let libva_drm = match dl::open(c"libva-drm.so.2") {
            Some(h) => h,
            None => {
                dl::close(libva);
                return None;
            }
        };

        let result = (|| -> Option<String> {
            type FnGetDisplayDrm = unsafe extern "C" fn(c_int) -> VADisplay;
            type FnSetCallback = unsafe extern "C" fn(
                VADisplay,
                Option<VAMessageCallback>,
                *mut c_void,
            ) -> Option<VAMessageCallback>;
            type FnInitialize = unsafe extern "C" fn(VADisplay, *mut c_int, *mut c_int) -> VAStatus;
            type FnTerminate = unsafe extern "C" fn(VADisplay) -> VAStatus;
            type FnMaxNum = unsafe extern "C" fn(VADisplay) -> c_int;
            type FnQueryProfiles =
                unsafe extern "C" fn(VADisplay, *mut VAProfile, *mut c_int) -> VAStatus;
            type FnQueryEntrypoints = unsafe extern "C" fn(
                VADisplay,
                VAProfile,
                *mut VAEntrypoint,
                *mut c_int,
            ) -> VAStatus;

            let get_display_drm: FnGetDisplayDrm =
                // SAFETY: `dl::sym` returned the non-null `vaGetDisplayDRM` symbol from `libva-drm.so.2`.
                unsafe { std::mem::transmute(dl::sym(libva_drm, c"vaGetDisplayDRM")?) };
            let initialize: FnInitialize =
                // SAFETY: `dl::sym` returned the non-null `vaInitialize` symbol from `libva.so.2`.
                unsafe { std::mem::transmute(dl::sym(libva, c"vaInitialize")?) };
            let terminate: FnTerminate =
                // SAFETY: `dl::sym` returned the non-null `vaTerminate` symbol from `libva.so.2`.
                unsafe { std::mem::transmute(dl::sym(libva, c"vaTerminate")?) };
            let max_num_profiles: FnMaxNum =
                // SAFETY: `dl::sym` returned the non-null `vaMaxNumProfiles` symbol from `libva.so.2`.
                unsafe { std::mem::transmute(dl::sym(libva, c"vaMaxNumProfiles")?) };
            let max_num_entrypoints: FnMaxNum =
                // SAFETY: `dl::sym` returned the non-null `vaMaxNumEntrypoints` symbol from `libva.so.2`.
                unsafe { std::mem::transmute(dl::sym(libva, c"vaMaxNumEntrypoints")?) };
            let query_profiles: FnQueryProfiles =
                // SAFETY: `dl::sym` returned the non-null `vaQueryConfigProfiles` symbol from `libva.so.2`.
                unsafe { std::mem::transmute(dl::sym(libva, c"vaQueryConfigProfiles")?) };
            let query_entrypoints: FnQueryEntrypoints =
                // SAFETY: `dl::sym` returned the non-null `vaQueryConfigEntrypoints` symbol from `libva.so.2`.
                unsafe { std::mem::transmute(dl::sym(libva, c"vaQueryConfigEntrypoints")?) };

            let set_info_cb: Option<FnSetCallback> =
                dl::sym(libva, c"vaSetInfoCallback").map(|p| {
                    // SAFETY: Optional `vaSetInfoCallback` symbol matches the libva signature.
                    unsafe { std::mem::transmute(p) }
                });
            let set_err_cb: Option<FnSetCallback> =
                dl::sym(libva, c"vaSetErrorCallback").map(|p| {
                    // SAFETY: Optional `vaSetErrorCallback` symbol matches the libva signature.
                    unsafe { std::mem::transmute(p) }
                });

            let mut decoders = Vec::new();
            let mut encoders = Vec::new();

            for node in render_nodes() {
                let Ok(c_node) = CString::new(node.as_str()) else {
                    continue;
                };
                // SAFETY: `c_node` is a valid NUL-terminated path under `/dev/dri`.
                let mut fd = unsafe { libc::open(c_node.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
                if fd < 0 {
                    // SAFETY: fallback read-only open when render node grants read-only access.
                    fd = unsafe { libc::open(c_node.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                }
                if fd < 0 {
                    continue;
                }

                // SAFETY: `fd` is a valid open DRM render node file descriptor.
                let dpy = unsafe { get_display_drm(fd) };
                if dpy.is_null() {
                    // SAFETY: `fd` is still open and must be closed cleanly.
                    unsafe {
                        libc::close(fd);
                    }
                    continue;
                }

                if let Some(f) = set_info_cb {
                    // SAFETY: `dpy` is a non-null `VADisplay`; noop callback prevents stdout/stderr noise.
                    unsafe {
                        f(dpy, Some(noop_va_msg), std::ptr::null_mut());
                    }
                }
                if let Some(f) = set_err_cb {
                    // SAFETY: `dpy` is a non-null `VADisplay`; noop callback prevents stderr noise.
                    unsafe {
                        f(dpy, Some(noop_va_msg), std::ptr::null_mut());
                    }
                }

                let mut major: c_int = 0;
                let mut minor: c_int = 0;
                // SAFETY: `dpy`, `major`, and `minor` point to valid initialized storage.
                if unsafe { initialize(dpy, &mut major, &mut minor) } == VA_STATUS_SUCCESS {
                    // SAFETY: `dpy` is initialized.
                    let max_prof = unsafe { max_num_profiles(dpy) };
                    // SAFETY: `dpy` is initialized.
                    let max_ep = unsafe { max_num_entrypoints(dpy) };
                    if (1..=4096).contains(&max_prof) && (1..=4096).contains(&max_ep) {
                        let mut profiles = vec![0i32; max_prof as usize];
                        let mut num_profiles: c_int = 0;
                        // SAFETY: `profiles` has capacity `max_prof` for `vaQueryConfigProfiles`.
                        if unsafe { query_profiles(dpy, profiles.as_mut_ptr(), &mut num_profiles) }
                            == VA_STATUS_SUCCESS
                            && num_profiles > 0
                        {
                            let count = (num_profiles as usize).min(profiles.len());
                            let mut entrypoints = vec![0i32; max_ep as usize];
                            for &prof in &profiles[..count] {
                                let Some(family) = va_profile_family(prof) else {
                                    continue;
                                };
                                let mut num_eps: c_int = 0;
                                // SAFETY: `entrypoints` has capacity `max_ep` for `vaQueryConfigEntrypoints`.
                                if unsafe {
                                    query_entrypoints(
                                        dpy,
                                        prof,
                                        entrypoints.as_mut_ptr(),
                                        &mut num_eps,
                                    )
                                } == VA_STATUS_SUCCESS
                                    && num_eps > 0
                                {
                                    let ep_count = (num_eps as usize).min(entrypoints.len());
                                    for &ep in &entrypoints[..ep_count] {
                                        match va_entrypoint_kind(ep) {
                                            Some(CodecDir::Decode) => decoders.push(family),
                                            Some(CodecDir::Encode) => encoders.push(family),
                                            None => {}
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // SAFETY: `dpy` was initialized by `vaInitialize` above.
                    unsafe {
                        terminate(dpy);
                    }
                } else {
                    // SAFETY: Clean up display allocation even if `vaInitialize` failed.
                    unsafe {
                        terminate(dpy);
                    }
                }
                // SAFETY: `fd` came from `libc::open` and is closed once.
                unsafe {
                    libc::close(fd);
                }
            }

            format_codecs(&decoders, &encoders)
        })();

        dl::close(libva_drm);
        dl::close(libva);
        result
    }
}

#[cfg(target_os = "macos")]
mod macos_vt {
    use super::{format_codecs, fourcc_codec_family};
    use crate::gpu_api::dl;
    use crate::macos_ffi::{
        kCFNumberSInt32Type, CFArrayGetCount, CFArrayGetTypeID, CFArrayGetValueAtIndex, CFArrayRef,
        CFBooleanGetTypeID, CFBooleanGetValue, CFBooleanRef, CFDictionaryGetTypeID,
        CFDictionaryGetValue, CFDictionaryRef, CFGetTypeID, CFNumberGetTypeID, CFNumberGetValue,
        CFNumberRef, CFStringRef, OwnedCF,
    };

    const DECODE_CANDIDATES: &[&[u8; 4]] = &[b"avc1", b"hvc1", b"vp09", b"av01", b"apch"];

    pub fn detect() -> Option<String> {
        let vt = dl::open(c"/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox")?;
        type FnDecodeSupported = unsafe extern "C" fn(u32) -> u8;
        type FnCopyEncoderList = unsafe extern "C" fn(CFDictionaryRef, *mut CFArrayRef) -> i32;

        let is_hw_decode: Option<FnDecodeSupported> = dl::sym(vt, c"VTIsHardwareDecodeSupported")
            .map(|p| {
                // SAFETY: symbol matches `VTIsHardwareDecodeSupported(CMVideoCodecType) -> Boolean`.
                unsafe { std::mem::transmute(p) }
            });
        let copy_encoder_list: Option<FnCopyEncoderList> = dl::sym(vt, c"VTCopyVideoEncoderList")
            .map(|p| {
                // SAFETY: symbol matches `VTCopyVideoEncoderList(CFDictionaryRef, CFArrayRef*)`.
                unsafe { std::mem::transmute(p) }
            });

        let mut decoders = Vec::new();
        if let Some(probe_dec) = is_hw_decode {
            for bytes in DECODE_CANDIDATES {
                let fourcc = u32::from_be_bytes(**bytes);
                // SAFETY: `probe_dec` takes a `u32` FourCC and returns `Boolean` (`0` or `1`).
                if unsafe { probe_dec(fourcc) } != 0 {
                    if let Some(family) = fourcc_codec_family(fourcc) {
                        decoders.push(family);
                    }
                }
            }
        }

        let mut encoders = Vec::new();
        if let Some(copy_enc) = copy_encoder_list {
            if let (Some(hw_sym), Some(codec_sym)) = (
                dl::sym(vt, c"kVTVideoEncoderList_IsHardwareAccelerated"),
                dl::sym(vt, c"kVTVideoEncoderList_CodecType"),
            ) {
                // SAFETY: symbols resolve to global `const CFStringRef` storage in VideoToolbox.
                let key_hw: CFStringRef = unsafe { *(hw_sym as *const CFStringRef) };
                // SAFETY: symbols resolve to global `const CFStringRef` storage in VideoToolbox.
                let key_codec: CFStringRef = unsafe { *(codec_sym as *const CFStringRef) };
                if !key_hw.is_null() && !key_codec.is_null() {
                    let mut list_ref: CFArrayRef = std::ptr::null();
                    // SAFETY: passing null options and writable `list_ref` out-pointer.
                    let status = unsafe { copy_enc(std::ptr::null(), &mut list_ref) };
                    if status == 0 && !list_ref.is_null() {
                        let _owned_list = OwnedCF(list_ref);
                        // SAFETY: `list_ref` is a valid non-null CF object owned via `OwnedCF`.
                        if unsafe { CFGetTypeID(list_ref) == CFArrayGetTypeID() } {
                            // SAFETY: confirmed `list_ref` is a `CFArrayRef`.
                            let count = unsafe { CFArrayGetCount(list_ref) };
                            for i in 0..count {
                                // SAFETY: `0 <= i < count` within bounds of `list_ref`.
                                let entry = unsafe { CFArrayGetValueAtIndex(list_ref, i) };
                                if entry.is_null()
                                        // SAFETY: `entry` is non-null CF item in array.
                                        || unsafe { CFGetTypeID(entry) != CFDictionaryGetTypeID() }
                                {
                                    continue;
                                }
                                let dict = entry as CFDictionaryRef;
                                // SAFETY: `dict` and `key_hw` are valid non-null CF objects.
                                let hw_val = unsafe { CFDictionaryGetValue(dict, key_hw) };
                                if hw_val.is_null()
                                        // SAFETY: `hw_val` is non-null CF value.
                                        || unsafe { CFGetTypeID(hw_val) != CFBooleanGetTypeID() }
                                        // SAFETY: verified `CFBooleanRef` type ID.
                                        || !unsafe { CFBooleanGetValue(hw_val as CFBooleanRef) }
                                {
                                    continue;
                                }
                                // SAFETY: `dict` and `key_codec` are valid non-null CF objects.
                                let codec_val = unsafe { CFDictionaryGetValue(dict, key_codec) };
                                if codec_val.is_null()
                                        // SAFETY: `codec_val` is non-null CF value.
                                        || unsafe { CFGetTypeID(codec_val) != CFNumberGetTypeID() }
                                {
                                    continue;
                                }
                                let mut fourcc_i32: i32 = 0;
                                // SAFETY: verified `CFNumberRef` type ID and writable `i32` output.
                                if unsafe {
                                    CFNumberGetValue(
                                        codec_val as CFNumberRef,
                                        kCFNumberSInt32Type,
                                        (&mut fourcc_i32 as *mut i32).cast(),
                                    )
                                } {
                                    if let Some(family) = fourcc_codec_family(fourcc_i32 as u32) {
                                        encoders.push(family);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let result = format_codecs(&decoders, &encoders);
        dl::close(vt);
        result
    }
}

#[cfg(target_os = "windows")]
mod windows_mf {
    use super::format_codecs;
    use crate::gpu_api::dl;
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MftRegisterTypeInfo {
        guid_major_type: Guid,
        guid_subtype: Guid,
    }

    const fn media_video_subtype(fourcc: u32) -> Guid {
        Guid {
            data1: fourcc,
            data2: 0x0000,
            data3: 0x0010,
            data4: [0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71],
        }
    }

    const MFT_CATEGORY_VIDEO_DECODER: Guid = Guid {
        data1: 0xd6c0_2d4b,
        data2: 0x6833,
        data3: 0x45b4,
        data4: [0x97, 0x1a, 0x05, 0xa4, 0xb0, 0x4b, 0xab, 0x91],
    };
    const MFT_CATEGORY_VIDEO_ENCODER: Guid = Guid {
        data1: 0xf79e_ac7d,
        data2: 0xe545,
        data3: 0x4387,
        data4: [0xbd, 0xee, 0xd6, 0x47, 0xd7, 0xbd, 0xe4, 0x2a],
    };
    const MF_MEDIA_TYPE_VIDEO: Guid = media_video_subtype(0x7364_6976);
    const MF_VIDEO_FORMAT_MPEG2: Guid = Guid {
        data1: 0xe06d_8026,
        data2: 0xdb46,
        data3: 0x11cf,
        data4: [0xb4, 0xd1, 0x00, 0x80, 0x5f, 0x6c, 0xbb, 0xea],
    };

    const SUBTYPES: &[(&str, Guid)] = &[
        ("H.264", media_video_subtype(0x3436_3248)),
        ("HEVC", media_video_subtype(0x4356_4548)),
        ("VP8", media_video_subtype(0x3038_5056)),
        ("VP9", media_video_subtype(0x3039_5056)),
        ("AV1", media_video_subtype(0x3130_5641)),
        ("MPEG-2", MF_VIDEO_FORMAT_MPEG2),
        ("MJPEG", media_video_subtype(0x4750_4a4d)),
    ];

    const MF_VERSION: u32 = 0x0002_0070;
    const MFSTARTUP_LITE: u32 = 1;
    const MFT_ENUM_FLAG_HARDWARE: u32 = 0x0000_0004;
    const MFT_ENUM_FLAG_SORTANDFILTER: u32 = 0x0000_0040;
    const COINIT_MULTITHREADED: u32 = 0;

    #[repr(C)]
    struct IUnknownVtbl {
        _query_interface: *const c_void,
        _add_ref: *const c_void,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    pub fn detect() -> Option<String> {
        let mfplat = dl::open(c"mfplat.dll")?;
        let ole32 = match dl::open(c"ole32.dll") {
            Some(h) => h,
            None => {
                dl::close(mfplat);
                return None;
            }
        };

        let result = (|| -> Option<String> {
            type FnMfStartup = unsafe extern "system" fn(u32, u32) -> i32;
            type FnMfShutdown = unsafe extern "system" fn() -> i32;
            type FnMftEnumEx = unsafe extern "system" fn(
                Guid,
                u32,
                *const MftRegisterTypeInfo,
                *const MftRegisterTypeInfo,
                *mut *mut *mut c_void,
                *mut u32,
            ) -> i32;
            type FnCoInitEx = unsafe extern "system" fn(*mut c_void, u32) -> i32;
            type FnCoUninit = unsafe extern "system" fn();
            type FnCoTaskMemFree = unsafe extern "system" fn(*mut c_void);

            let mf_startup: FnMfStartup =
                // SAFETY: `MFStartup` resolved cleanly from System32 `mfplat.dll`.
                unsafe { std::mem::transmute(dl::sym(mfplat, c"MFStartup")?) };
            let mf_shutdown: FnMfShutdown =
                // SAFETY: `MFShutdown` resolved cleanly from System32 `mfplat.dll`.
                unsafe { std::mem::transmute(dl::sym(mfplat, c"MFShutdown")?) };
            let mft_enum_ex: FnMftEnumEx =
                // SAFETY: `MFTEnumEx` resolved cleanly from System32 `mfplat.dll`.
                unsafe { std::mem::transmute(dl::sym(mfplat, c"MFTEnumEx")?) };
            let co_task_mem_free: FnCoTaskMemFree =
                // SAFETY: `CoTaskMemFree` resolved cleanly from System32 `ole32.dll`.
                unsafe { std::mem::transmute(dl::sym(ole32, c"CoTaskMemFree")?) };

            let co_init: Option<FnCoInitEx> = dl::sym(ole32, c"CoInitializeEx").map(|p| {
                // SAFETY: `CoInitializeEx` resolved cleanly from `ole32.dll`.
                unsafe { std::mem::transmute(p) }
            });
            let co_uninit: Option<FnCoUninit> = dl::sym(ole32, c"CoUninitialize").map(|p| {
                // SAFETY: `CoUninitialize` resolved cleanly from `ole32.dll`.
                unsafe { std::mem::transmute(p) }
            });

            // Initialize MTA COM if this worker thread does not already have an apartment;
            // only uninitialize when S_OK (0) or S_FALSE (1) was returned.
            let need_co_uninit = if let Some(init) = co_init {
                // SAFETY: first parameter must be null per Win32 `CoInitializeEx` docs.
                let hr = unsafe { init(std::ptr::null_mut(), COINIT_MULTITHREADED) };
                hr == 0 || hr == 1
            } else {
                false
            };

            // SAFETY: `MFStartup` initializes Media Foundation (`MFSTARTUP_LITE`) once on this run.
            if unsafe { mf_startup(MF_VERSION, MFSTARTUP_LITE) } < 0 {
                if need_co_uninit {
                    if let Some(uninit) = co_uninit {
                        // SAFETY: pairs successful `CoInitializeEx` above.
                        unsafe { uninit() };
                    }
                }
                return None;
            }

            let probe_category = |category: Guid, is_decoder: bool| -> Vec<&'static str> {
                let mut found = Vec::new();
                for &(label, subtype) in SUBTYPES {
                    let info = MftRegisterTypeInfo {
                        guid_major_type: MF_MEDIA_TYPE_VIDEO,
                        guid_subtype: subtype,
                    };
                    let (in_ptr, out_ptr) = if is_decoder {
                        (&info as *const MftRegisterTypeInfo, std::ptr::null())
                    } else {
                        (std::ptr::null(), &info as *const MftRegisterTypeInfo)
                    };
                    let mut activates: *mut *mut c_void = std::ptr::null_mut();
                    let mut count: u32 = 0;
                    // SAFETY: `in_ptr`/`out_ptr` are valid or null; `activates` & `count` are writable.
                    let hr = unsafe {
                        mft_enum_ex(
                            category,
                            MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                            in_ptr,
                            out_ptr,
                            &mut activates,
                            &mut count,
                        )
                    };
                    if hr >= 0 && count > 0 {
                        found.push(label);
                    }
                    if !activates.is_null() {
                        // SAFETY: `activates` points to an array of `count` `IMFActivate*` COM pointers.
                        unsafe {
                            let slice = std::slice::from_raw_parts(activates, count as usize);
                            for &act in slice {
                                if !act.is_null() {
                                    let vtbl = *(act as *const *const IUnknownVtbl);
                                    ((*vtbl).release)(act);
                                }
                            }
                            co_task_mem_free(activates.cast());
                        }
                    }
                }
                found
            };

            let decoders = probe_category(MFT_CATEGORY_VIDEO_DECODER, true);
            let encoders = probe_category(MFT_CATEGORY_VIDEO_ENCODER, false);

            // SAFETY: pairs the successful `MFStartup` call above.
            unsafe {
                mf_shutdown();
            }
            if need_co_uninit {
                if let Some(uninit) = co_uninit {
                    // SAFETY: pairs successful `CoInitializeEx` above.
                    unsafe {
                        uninit();
                    }
                }
            }

            format_codecs(&decoders, &encoders)
        })();

        dl::close(ole32);
        dl::close(mfplat);
        result
    }
}

/// Detects hardware-accelerated video decode and encode codec families.
pub fn detect_codecs() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        linux_va::detect()
    }
    #[cfg(target_os = "macos")]
    {
        macos_vt::detect()
    }
    #[cfg(target_os = "windows")]
    {
        windows_mf::detect()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_codecs_dedups_and_orders() {
        assert_eq!(format_codecs(&[], &[]), None);
        assert_eq!(
            format_codecs(&["VP9", "H.264", "VP9", "AV1"], &["HEVC", "H.264"]),
            Some("Decode: H.264, VP9, AV1 | Encode: H.264, HEVC".to_string())
        );
        assert_eq!(
            format_codecs(&["MJPEG", "VP8", "MPEG-2"], &[]),
            Some("Decode: VP8, MPEG-2, MJPEG".to_string())
        );
        assert_eq!(
            format_codecs(&[], &["ProRes", "AV1"]),
            Some("Encode: AV1, ProRes".to_string())
        );
    }

    #[test]
    fn test_va_profile_and_entrypoint_mapping() {
        assert_eq!(va_profile_family(6), Some("H.264"));
        assert_eq!(va_profile_family(12), Some("MJPEG"));
        assert_eq!(va_profile_family(14), Some("VP8"));
        assert_eq!(va_profile_family(17), Some("HEVC"));
        assert_eq!(va_profile_family(19), Some("VP9"));
        assert_eq!(va_profile_family(32), Some("AV1"));
        assert_eq!(va_profile_family(-1), None);

        assert_eq!(va_entrypoint_kind(1), Some(CodecDir::Decode));
        assert_eq!(va_entrypoint_kind(6), Some(CodecDir::Encode));
        assert_eq!(va_entrypoint_kind(8), Some(CodecDir::Encode));
        assert_eq!(va_entrypoint_kind(99), None);
    }

    #[test]
    fn test_macos_fourcc_codec_family() {
        assert_eq!(
            fourcc_codec_family(u32::from_be_bytes(*b"avc1")),
            Some("H.264")
        );
        assert_eq!(
            fourcc_codec_family(u32::from_be_bytes(*b"hvc1")),
            Some("HEVC")
        );
        assert_eq!(
            fourcc_codec_family(u32::from_be_bytes(*b"vp09")),
            Some("VP9")
        );
        assert_eq!(
            fourcc_codec_family(u32::from_be_bytes(*b"av01")),
            Some("AV1")
        );
        assert_eq!(
            fourcc_codec_family(u32::from_be_bytes(*b"apch")),
            Some("ProRes")
        );
        assert_eq!(fourcc_codec_family(0), None);
    }
}
