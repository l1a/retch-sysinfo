/// Builds a fake cpufreq tree: one `policyN` per `(max_freq, affected)` entry, where
/// `affected: None` writes no `affected_cpus` file at all.
fn fake_cpufreq(name: &str, policies: &[(u64, Option<&str>)]) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("retch-cpufreq-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (i, (freq, affected)) in policies.iter().enumerate() {
        let dir = root.join(format!("policy{i}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cpuinfo_max_freq"), format!("{freq}\n")).unwrap();
        if let Some(a) = affected {
            std::fs::write(dir.join("affected_cpus"), a).unwrap();
        }
    }
    root
}

#[test]
fn hybrid_per_cpu_policies_need_no_affected_cpus() {
    // 4 P-cores at 5 GHz, 8 E-cores at 3.8 GHz, one policy per CPU, and no
    // `affected_cpus` files: the count must come from the policy count alone.
    let mut p: Vec<(u64, Option<&str>)> = vec![(5_000_000, None); 4];
    p.extend(vec![(3_800_000, None); 8]);
    let root = fake_cpufreq("percpu", &p);
    assert_eq!(hybrid_cores_in(&root, 12).as_deref(), Some("4P + 8E / 12T"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn hybrid_cluster_policies_still_read_affected_cpus() {
    // big.LITTLE style: cluster policies, deliberately unequal in size so a P/E swap
    // cannot produce the same string.
    let root = fake_cpufreq(
        "cluster",
        &[
            (2_400_000, Some("0 1\n")),
            (1_800_000, Some("2 3 4 5 6 7\n")),
        ],
    );
    assert_eq!(hybrid_cores_in(&root, 8).as_deref(), Some("2P + 6E / 8T"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn hybrid_is_none_for_one_or_three_tiers() {
    let one = fake_cpufreq("one", &[(3_000_000, None); 8]);
    assert_eq!(
        hybrid_cores_in(&one, 8),
        None,
        "a single tier is not hybrid"
    );
    let _ = std::fs::remove_dir_all(&one);
    let three = fake_cpufreq(
        "three",
        &[(3_000_000, None), (2_000_000, None), (1_000_000, None)],
    );
    assert_eq!(hybrid_cores_in(&three, 3), None, "three tiers are not P/E");
    let _ = std::fs::remove_dir_all(&three);
}

#[test]
fn hybrid_is_none_when_policies_do_not_cover_every_cpu() {
    let root = fake_cpufreq(
        "partial",
        &[(5_000_000, Some("0 1\n")), (3_000_000, Some("2\n"))],
    );
    assert_eq!(hybrid_cores_in(&root, 8), None);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn remaining_wait_covers_only_what_the_work_in_between_did_not() {
    use std::time::Duration;
    let ms = Duration::from_millis;
    assert_eq!(remaining_wait(ms(200), ms(0)), ms(200), "nothing elapsed");
    assert_eq!(remaining_wait(ms(200), ms(157)), ms(43), "the remainder");
    assert_eq!(remaining_wait(ms(200), ms(200)), ms(0), "exactly spent");
    // The `--long` case this exists for: a 237 ms scope already covers the interval,
    // so the old fixed 200 ms sleep after it was entirely wasted.
    assert_eq!(
        remaining_wait(ms(200), ms(237)),
        ms(0),
        "overspent, no wait"
    );
}

#[test]
fn exclude_own_usage_removes_retchs_share_of_the_machine() {
    use std::time::Duration;
    let ms = Duration::from_millis;
    // 100 ms of retch CPU over a 200 ms window on 4 CPUs is 12.5% of the machine.
    assert!((exclude_own_usage(20.0, ms(100), ms(200), 4) - 7.5).abs() < 1e-4);
    // The same work is a far smaller share of a 32-thread machine: 1.5625%.
    assert!((exclude_own_usage(3.0, ms(100), ms(200), 32) - 1.4375).abs() < 1e-4);
    // No own time, nothing removed.
    assert_eq!(exclude_own_usage(5.0, ms(0), ms(200), 8), 5.0);
}

#[test]
fn exclude_own_usage_never_goes_negative_or_divides_by_zero() {
    use std::time::Duration;
    let ms = Duration::from_millis;
    assert_eq!(exclude_own_usage(1.0, ms(100), ms(200), 4), 0.0, "clamped");
    assert_eq!(
        exclude_own_usage(5.0, ms(10), ms(0), 4),
        5.0,
        "empty window"
    );
    assert_eq!(exclude_own_usage(5.0, ms(10), ms(200), 0), 5.0, "no CPUs");
}

/// Mixing process-lifetime ticks with job ticks via `max` at each snapshot drops
/// child-process CPU from the later delta. A job reading, even zero, must win.
#[test]
fn combine_own_cpu_ticks_uses_job_clock_alone() {
    assert_eq!(super::combine_own_cpu_ticks(1000, None), 1000);
    assert_eq!(super::combine_own_cpu_ticks(1000, Some(0)), 0);
    assert_eq!(super::combine_own_cpu_ticks(1050, Some(250)), 250);
    let t0 = super::combine_own_cpu_ticks(1000, Some(0));
    let t1 = super::combine_own_cpu_ticks(1050, Some(250));
    assert_eq!(t1.saturating_sub(t0), 250, "job delta includes children");
    let (proc0, job0, proc1, job1) = (1000u64, 0u64, 1050u64, 250u64);
    let old0 = proc0.max(job0);
    let old1 = proc1.max(job1);
    assert_eq!(
        old1.saturating_sub(old0),
        50,
        "the max() mix that Bugbot caught"
    );
}

/// `own_cpu_time` must actually move when this process burns CPU — a getrusage /
/// GetProcessTimes call that silently returned zero would make the correction a no-op.
#[test]
fn own_cpu_time_counts_work_done_by_this_process() {
    let before = own_cpu_time();
    let t = std::time::Instant::now();
    let mut x: u64 = 0;
    while t.elapsed() < std::time::Duration::from_millis(50) {
        x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
    }
    let used = own_cpu_time().saturating_sub(before);
    assert!(
        used >= std::time::Duration::from_millis(15),
        "50 ms of busy work registered as {used:?}"
    );
}

#[test]
fn windows_helpers_format_logon_brightness_and_power_adapter() {
    assert_eq!(
        super::format_windows_logon_ui(Some("10.0.26100.9549".to_string())),
        "Logon User Interface 10.0.26100.9549"
    );
    assert_eq!(super::format_windows_logon_ui(None), "Logon User Interface");
    assert_eq!(super::windows_display_brightness_level(1, 90, 60), 90);
    assert_eq!(super::windows_display_brightness_level(2, 90, 60), 60);
    assert_eq!(
        super::windows_power_adapter_status(1, 1).as_deref(),
        Some("AC (connected)")
    );
    assert_eq!(
        super::windows_power_adapter_status(0, 1).as_deref(),
        Some("AC (not connected)")
    );
    assert_eq!(super::windows_power_adapter_status(1, 128), None);
    assert_eq!(super::windows_power_adapter_status(1, 255), None);
}

#[test]
fn resolve_current_user_handles_unix_windows_and_blank_env() {
    assert_eq!(
        super::resolve_current_user(Some("alice"), Some("logname"), Some("WIN"), false),
        Some("alice".to_string())
    );
    assert_eq!(
        super::resolve_current_user(Some("  "), Some("logname"), None, false),
        Some("logname".to_string())
    );
    assert_eq!(
        super::resolve_current_user(Some("unix"), Some("logname"), Some("winuser"), true),
        Some("winuser".to_string())
    );
    assert_eq!(
        super::resolve_current_user(Some("fallback"), None, Some(""), true),
        Some("fallback".to_string())
    );
    assert_eq!(
        super::resolve_current_user(Some("   "), Some(""), Some("\t"), false),
        None
    );
}

/// `cpu-usage` requested on its own has no probes to overlap with, so the run must
/// still span the full minimum interval — a shorter one would diff two samples taken
/// almost together and report noise. Guards against the wait being computed from the
/// wrong starting point, or skipped.
#[cfg(not(target_os = "windows"))]
#[test]
fn cpu_usage_alone_still_waits_out_the_minimum_interval() {
    let opts = CollectOptions {
        fields: Some(vec!["cpu-usage".to_string()]),
        ..Default::default()
    };
    let t0 = std::time::Instant::now();
    let _ = SystemInfo::collect(opts).expect("collect");
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL,
        "cpu-usage alone took {elapsed:?}, under sysinfo's {:?} minimum",
        sysinfo::MINIMUM_CPU_UPDATE_INTERVAL
    );
}

#[test]
fn cpu_refresh_kind_is_none_unless_freq_or_usage_needs_sys() {
    // Plain `cpu` no longer loads the list into `sys`; its probe reads its own.
    assert!(cpu_refresh_kind(false, false).is_none());
}

#[test]
fn cpu_refresh_kind_for_plain_cpu_asks_for_neither_flag() {
    // Brand and core count come from the static CPU list. Asking for frequency here
    // is what made every `--short` run pay ~195 ms of performance-counter setup on
    // Windows for a field it does not display.
    let kind = own_cpu_refresh_kind();
    assert!(!kind.frequency(), "plain `cpu` must not request frequency");
    assert!(!kind.usage(), "plain `cpu` must not request cpu usage");
}

#[test]
fn cpu_refresh_kind_asks_for_frequency_only_for_cpu_freq() {
    let kind = cpu_refresh_kind(true, false).expect("cpu-freq selected");
    assert!(
        kind.frequency(),
        "`cpu-freq` reads Cpu::frequency() and must request it"
    );
}

#[test]
fn cpu_refresh_kind_asks_for_usage_only_off_windows() {
    let kind = cpu_refresh_kind(false, true).expect("cpu-usage selected");
    if cfg!(target_os = "windows") {
        // The Windows arm diffs its own GetSystemTimes samples and never reads
        // sysinfo's counters, so priming them would be unread cost.
        assert!(!kind.usage());
    } else {
        // The Unix arm deltas against this baseline; without it the reading is zero.
        assert!(kind.usage());
    }
    assert!(!kind.frequency(), "cpu-usage must not drag in frequency");
}

fn collect_fields(fields: &[&str]) -> SystemInfo {
    SystemInfo::collect(CollectOptions {
        fields: Some(fields.iter().map(|f| f.to_string()).collect()),
        ..Default::default()
    })
    .expect("collect")
}

/// `cpu` is filled by two different paths since v0.20.4 — its own probe when `sys` has
/// no CPU list, `sys` when `cpu-freq` loaded one — and both must give the same name
/// and a real core string. A path that forgot to fill a value would show here as an
/// empty name or zero cores.
#[test]
fn cpu_fields_are_the_same_whichever_path_fills_them() {
    let alone = collect_fields(&["cpu"]);
    let with_freq = collect_fields(&["cpu", "cpu-freq"]);
    assert!(!alone.cpu.is_empty(), "name read by the probe itself");
    assert!(
        alone.cpu_cores > 0,
        "logical count read by the probe itself"
    );
    assert!(!alone.cpu_core_info.is_empty());
    assert_eq!(alone.cpu, with_freq.cpu, "same name from either path");
    assert_eq!(alone.cpu_cores, with_freq.cpu_cores);
    assert_eq!(alone.cpu_core_info, with_freq.cpu_core_info);
}

/// The concurrent split (hybrid on one thread, physical count on another, joined
/// afterwards) must produce exactly what the public `format_cpu_cores` does.
#[test]
fn cpu_core_string_matches_format_cpu_cores() {
    let info = collect_fields(&["cpu"]);
    assert_eq!(
        info.cpu_core_info,
        format_cpu_cores(info.cpu_cores, System::physical_core_count().ok())
    );
}

/// The Windows fallback source must exist and hold a name on real Windows machines —
/// including the ARM64 runner, where sysinfo's own brand is always empty.
#[cfg(target_os = "windows")]
#[test]
fn windows_registry_has_a_cpu_name() {
    let name = windows_cpu_name();
    assert!(
        name.as_deref().is_some_and(|n| !n.is_empty()),
        "ProcessorNameString missing: {name:?}"
    );
}

#[test]
fn cpu_fields_stay_empty_when_cpu_is_not_requested() {
    let info = collect_fields(&["os"]);
    assert!(info.cpu.is_empty());
    assert_eq!(info.cpu_cores, 0);
    assert!(info.cpu_core_info.is_empty());
}

#[test]
fn sort_temps_puts_cpu_and_core_first() {
    let mut temps = vec![
        "nvme: 40°C".into(),
        "CPU: 55°C".into(),
        "wifi: 30°C".into(),
        "Core 0: 54°C".into(),
    ];
    sort_temps_cpu_first(&mut temps);
    assert!(
        is_cpu_temp(&temps[0]) && is_cpu_temp(&temps[1]),
        "CPU/core lines first: {temps:?}"
    );
    assert!(!is_cpu_temp(&temps[2]) && !is_cpu_temp(&temps[3]));
}

#[test]
fn temp_and_wm_stay_empty_when_not_requested() {
    let info = collect_fields(&["os"]);
    assert!(info.temps.is_empty());
    assert!(info.wm.is_none());
}

/// Sensor labels only: live readings move by a degree between two hwmon walks,
/// and sysinfo's enumeration order is not stable, so comparing the formatted
/// lines would flake (seen as `mt7925` 43 vs 45 °C and a reshuffled nvme list).
fn temp_sensor_labels(temps: &[String]) -> std::collections::BTreeSet<&str> {
    temps
        .iter()
        .map(|line| line.split_once(':').map(|(n, _)| n).unwrap_or(line))
        .collect()
}

/// The concurrent `temp`/`wm` threads must still fill both fields. A join that
/// dropped a handle would show here as empty-when-requested or a different WM.
#[test]
fn temp_and_wm_together_match_each_field_alone() {
    let together = collect_fields(&["temp", "wm"]);
    let temp_only = collect_fields(&["temp"]);
    let wm_only = collect_fields(&["wm"]);
    assert_eq!(
        temp_sensor_labels(&together.temps),
        temp_sensor_labels(&temp_only.temps)
    );
    assert_eq!(together.wm, wm_only.wm);
}

#[test]
fn temp_unit_formats_celsius_and_fahrenheit() {
    assert_eq!(TempUnit::Celsius.format_celsius(0.0), "0°C");
    assert_eq!(TempUnit::Celsius.format_celsius(59.4), "59°C");
    assert_eq!(TempUnit::Fahrenheit.format_celsius(0.0), "32°F");
    assert_eq!(TempUnit::Fahrenheit.format_celsius(60.0), "140°F");
    assert_eq!(TempUnit::Fahrenheit.format_celsius(80.0), "176°F");
}

#[test]
fn offline_and_private_skip_network_and_domain_probes() {
    let offline = SystemInfo::collect(CollectOptions {
        fields: Some(vec!["os".into(), "public-ip".into(), "weather".into()]),
        offline: true,
        ..Default::default()
    })
    .expect("offline collect");
    assert!(offline.public_ip.is_none());
    assert!(offline.weather.is_none());

    let private = SystemInfo::collect(CollectOptions {
        fields: Some(vec![
            "os".into(),
            "public-ip".into(),
            "domain".into(),
            "domain-search".into(),
            "dns".into(),
        ]),
        private: true,
        ..Default::default()
    })
    .expect("private collect");
    assert!(private.public_ip.is_none());
    assert!(private.domain.is_none());
    assert!(private.domain_search.is_empty());
    assert!(private.dns.is_empty());
}

#[test]
fn load_is_probed_only_when_selected_and_never_on_windows() {
    assert!(
        !should_probe_load(false),
        "an unselected `load` must not be probed on any platform"
    );
    if cfg!(target_os = "windows") {
        assert!(
            !should_probe_load(true),
            "sysinfo's Windows load average samples every 5 s from a zeroed static,                  so it can only ever report 0.00 in a process this short-lived"
        );
    } else {
        assert!(should_probe_load(true));
    }
}

#[test]
fn shell_and_terminal_each_load_the_process_list_on_their_own() {
    // Both walk the process tree from retch's own pid. Before v0.17.6 only `procs` and
    // `audio` loaded the list, so `--fields shell` alone found no tree to walk and
    // reported the shell the environment implied rather than the one running retch.
    // On Linux and macOS none of these use sysinfo's process table any more (Linux reads
    // `/proc` through `proc_tree`, macOS reads `libproc` through `macos_ffi`), so on
    // both platforms the rule inverts: the list must never be loaded.
    let expected = !cfg!(any(target_os = "linux", target_os = "macos"));
    let only = |field: &'static str| move |f: &str| f == field;
    assert_eq!(needs_process_list(only("shell")), expected, "shell alone");
    assert_eq!(
        needs_process_list(only("terminal")),
        expected,
        "terminal alone"
    );
    assert_eq!(
        needs_process_list(only("terminal-font")),
        expected,
        "terminal-font alone"
    );
    assert_eq!(
        needs_process_list(only("terminal-theme")),
        expected,
        "terminal-theme alone"
    );
    assert_eq!(needs_process_list(only("procs")), expected, "procs alone");
    assert!(
        !needs_process_list(only("wm")),
        "wm must not load sysinfo's process list on any platform"
    );
    assert!(
        !needs_process_list(|_: &str| false),
        "no consumer selected: the list must not be loaded"
    );
}

#[test]
fn audio_and_the_default_mode_never_load_the_process_list() {
    // `audio` was listed as a consumer until v0.20.29 although no platform read the
    // table for it, so the default mode (which selects `audio` but not `procs`,
    // `shell` or `terminal`) paid 6.6–11.8 ms of `sys-init` on macOS for nothing.
    assert!(
        !needs_process_list(|f: &str| f == "audio"),
        "audio alone must not load the process list"
    );
    // The default mode's field set, as `src/fields.rs` defines it.
    const DEFAULT_MODE: &[&str] = &[
        "os",
        "kernel",
        "host",
        "cpu",
        "cpu-cache",
        "motherboard",
        "gpu",
        "display",
        "audio",
        "camera",
        "memory",
        "phys-mem",
        "swap",
        "load",
        "disk",
        "phys-disk",
        "net",
        "uptime",
    ];
    assert!(
        !needs_process_list(|f: &str| DEFAULT_MODE.contains(&f)),
        "the default mode must not load the process list"
    );
}

use super::*;

#[cfg(target_os = "linux")]
#[test]
fn test_login_manager_from_unit() {
    assert_eq!(
        login_manager_from_unit("gdm.service").as_deref(),
        Some("GDM")
    );
    assert_eq!(
        login_manager_from_unit("gdm3.service").as_deref(),
        Some("GDM")
    );
    assert_eq!(
        login_manager_from_unit("sddm.service").as_deref(),
        Some("SDDM")
    );
    assert_eq!(
        login_manager_from_unit("lightdm.service").as_deref(),
        Some("LightDM")
    );
    // Unknown manager: Title-cased, .service stripped, rest preserved.
    assert_eq!(
        login_manager_from_unit("emptty.service").as_deref(),
        Some("Emptty")
    );
    // No .service suffix is tolerated.
    assert_eq!(login_manager_from_unit("ly").as_deref(), Some("Ly"));
    // Empty / suffix-only stems yield None.
    assert_eq!(login_manager_from_unit("").as_deref(), None);
    assert_eq!(login_manager_from_unit(".service").as_deref(), None);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_brightness_percent() {
    assert_eq!(brightness_percent(50, 100).as_deref(), Some("50%"));
    assert_eq!(brightness_percent(100, 100).as_deref(), Some("100%"));
    assert_eq!(brightness_percent(0, 100).as_deref(), Some("0%"));
    // Rounding: 133/255 ≈ 52.16% → 52%.
    assert_eq!(brightness_percent(133, 255).as_deref(), Some("52%"));
    // Divide-by-zero guard.
    assert_eq!(brightness_percent(10, 0), None);
}

/// Verbatim excerpt from `/System/Library/CoreServices/loginwindow.app/Contents/
/// Info.plist` on macOS 26 — the file is plain XML there, not a binary plist, which is
/// what makes a dependency-free scan reasonable.
#[test]
fn test_parse_plist_string() {
    const PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>loginwindow</string>
	<key>CFBundleShortVersionString</key>
	<string>9.0</string>
	<key>CFBundleVersion</key>
	<string>3085.6.3</string>
</dict>
</plist>"#;
    assert_eq!(
        parse_plist_string(PLIST, "CFBundleShortVersionString").as_deref(),
        Some("9.0")
    );
    assert_eq!(
        parse_plist_string(PLIST, "CFBundleVersion").as_deref(),
        Some("3085.6.3")
    );
    // A key that is not present yields None rather than the next string in the file,
    // which is the failure mode a naive scan would have.
    assert_eq!(parse_plist_string(PLIST, "NoSuchKey"), None);
}

/// A key whose value is not a string must not borrow the *next* key's string.
///
/// Without the intervening-`<key>` guard this returns `"unrelated"` for `Flag` — a
/// confidently wrong version number rather than an absent one.
#[test]
fn test_parse_plist_string_rejects_a_non_string_value() {
    const PLIST: &str = r#"<dict>
	<key>Flag</key>
	<true/>
	<key>Other</key>
	<string>unrelated</string>
</dict>"#;
    assert_eq!(parse_plist_string(PLIST, "Flag"), None);
    assert_eq!(
        parse_plist_string(PLIST, "Other").as_deref(),
        Some("unrelated")
    );
}

#[test]
fn test_format_login_window() {
    assert_eq!(format_login_window(Some("9.0".into())), "Login Window 9.0");
    // No version read: still name the manager rather than reporting nothing, since
    // macOS always has exactly one and its presence is not in doubt.
    assert_eq!(format_login_window(None), "Login Window");
}

#[test]
fn test_format_power_adapter_watts() {
    assert_eq!(format_power_adapter_watts(96), "96W (connected)");
    // A non-positive wattage describes no real adapter, so the number is dropped
    // rather than printed as "0W (connected)".
    assert_eq!(format_power_adapter_watts(0), "connected");
    assert_eq!(format_power_adapter_watts(-1), "connected");
}

/// The macOS backlight triple is rebased onto a zero floor before being handed to the
/// shared percentage helper. Pins that arithmetic with the values this machine
/// actually reports, plus a nonzero-floor case the hardware here does not produce.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_backlight_triple_rebasing() {
    // Measured on an M3 Pro: value 32768, min 0, max 65536.
    let (val, min, max) = (32768i64, 0i64, 65536i64);
    assert_eq!(
        brightness_percent((val - min) as u64, (max - min) as u64).as_deref(),
        Some("50%")
    );
    // A nonzero floor must not inflate the reading: halfway between 100 and 300 is
    // 50%, not the 67% a naive value/max would give.
    assert_eq!(
        brightness_percent((200i64 - 100) as u64, (300i64 - 100) as u64).as_deref(),
        Some("50%")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_format_power_adapter() {
    assert_eq!(format_power_adapter("AC", "1"), "AC (connected)");
    assert_eq!(format_power_adapter("ADP1", "0"), "ADP1 (not connected)");
    // Missing/garbage online flag degrades to "unknown" rather than panicking.
    assert_eq!(format_power_adapter("AC", ""), "AC (unknown)");
}

#[test]
fn test_format_tpm_version() {
    // The spec names are 1.2 and 2.0, so the minor part is a lookup, not "major.0".
    assert_eq!(format_tpm_version("2").as_deref(), Some("2.0"));
    assert_eq!(format_tpm_version("1").as_deref(), Some("1.2"));
    // sysfs reads carry a trailing newline.
    assert_eq!(format_tpm_version("2\n").as_deref(), Some("2.0"));
    // An unrecognised or unreadable major is reported as absent, never invented.
    assert_eq!(format_tpm_version("3"), None);
    assert_eq!(format_tpm_version(""), None);
    assert_eq!(format_tpm_version("garbage"), None);
}

#[cfg(target_os = "windows")]
#[test]
fn test_win_cpu_usage_percent() {
    use super::win_cpu::usage_percent;
    // kernel includes idle. Δidle=50, Δkernel=100 (incl. idle), Δuser=50 → total=150,
    // busy=150-50=100 → 66.67%.
    let u = usage_percent((0, 0, 0), (50, 100, 50));
    assert!((u - 66.6667).abs() < 0.01, "got {}", u);

    // Fully idle: Δidle == Δkernel, Δuser=0 → 0%.
    assert_eq!(usage_percent((0, 0, 0), (100, 100, 0)), 0.0);

    // Fully busy: no idle delta → 100%.
    assert_eq!(usage_percent((0, 0, 0), (0, 100, 100)), 100.0);

    // No time elapsed (zero total) → 0%, no divide-by-zero.
    assert_eq!(usage_percent((5, 10, 10), (5, 10, 10)), 0.0);
}

// NOTE: these exercise the pure fallback formatter `format_cpu_cores_plain`, not the
// public `format_cpu_cores`. The latter first reads the *host's* real CPU topology and
// returns a "NP + ME / KT" hybrid string on Intel P/E (and Apple Silicon) machines,
// ignoring the passed-in counts — so calling it with fixed args is machine-dependent
// and fails on hybrids (an i7-1360P produced "8P + 8E / 16T" for `(16, Some(8))`).
#[test]
fn test_format_cpu_cores_no_hyperthreading() {
    // Physical == logical: show plain "N cores"
    assert_eq!(format_cpu_cores_plain(4, Some(4)), "4 cores");
}

#[test]
fn test_format_cpu_cores_hyperthreaded() {
    // Physical < logical: show "NC / NT"
    assert_eq!(format_cpu_cores_plain(16, Some(8)), "8C / 16T");
}

#[test]
fn test_format_cpu_cores_unknown_physical() {
    // No physical count available: fall back to "N cores"
    assert_eq!(format_cpu_cores_plain(8, None), "8 cores");
}

#[test]
fn test_format_cpu_cores_physical_equals_zero() {
    // Degenerate: physical reported as 0 — treat same as unknown
    // physical(0) < logical(8), so would print "0C / 8T"; acceptable but
    // let's confirm the branch taken
    let result = format_cpu_cores_plain(8, Some(0));
    assert!(result.contains("8"), "should mention 8 threads: {}", result);
}

#[cfg(target_os = "linux")]
#[test]
fn test_detect_cpu_cache_returns_some_on_linux() {
    // On a real Linux machine the sysfs cache dir exists; result should be Some
    // and contain at least one cache level label.
    if std::path::Path::new("/sys/devices/system/cpu/cpu0/cache").exists() {
        let result = detect_cpu_cache();
        assert!(result.is_some(), "expected cache info on Linux with sysfs");
        let s = result.unwrap();
        assert!(
            s.contains("L1") || s.contains("L2") || s.contains("L3"),
            "expected cache level labels, got: {}",
            s
        );
    }
}

#[test]
fn test_normalize_desktop_name_known() {
    assert_eq!(normalize_desktop_name("gnome"), "GNOME");
    assert_eq!(normalize_desktop_name("GNOME"), "GNOME");
    assert_eq!(normalize_desktop_name("kde"), "KDE Plasma");
    assert_eq!(normalize_desktop_name("plasma"), "KDE Plasma");
    assert_eq!(normalize_desktop_name("KDE Plasma"), "KDE Plasma");
    assert_eq!(normalize_desktop_name("xfce"), "XFCE");
    assert_eq!(normalize_desktop_name("lxqt"), "LXQt");
    assert_eq!(normalize_desktop_name("mate"), "MATE");
    assert_eq!(normalize_desktop_name("cinnamon"), "Cinnamon");
    assert_eq!(normalize_desktop_name("e"), "Enlightenment");
}

#[test]
fn test_normalize_desktop_name_unknown_lowercase() {
    // Unknown all-lowercase names get title-cased.
    assert_eq!(normalize_desktop_name("budgie"), "Budgie");
    assert_eq!(normalize_desktop_name("niri"), "Niri");
}

#[test]
fn test_normalize_desktop_name_unknown_mixed() {
    // Unknown mixed-case names are preserved as-is.
    assert_eq!(normalize_desktop_name("MyDE"), "MyDE");
}

#[test]
fn test_normalize_desktop_name_trims_whitespace() {
    assert_eq!(normalize_desktop_name("  gnome  "), "GNOME");
    assert_eq!(normalize_desktop_name(" niri "), "Niri");
}

#[cfg(target_os = "linux")]
#[test]
fn test_detect_desktop_from_proc_returns_option() {
    // Just verify it runs without panicking and returns a sane value.
    let result = detect_desktop_from_proc();
    if let Some(ref de) = result {
        assert!(!de.is_empty(), "desktop name should not be empty");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_detect_cpu_freq_range_returns_ordered_pair() {
    if std::path::Path::new("/sys/devices/system/cpu/cpufreq").exists() {
        if let Some((min, max)) = detect_cpu_freq_range() {
            assert!(
                min <= max,
                "min freq should be <= max freq: {} > {}",
                min,
                max
            );
            assert!(min > 0, "min freq should be positive");
        }
    }
}

#[test]
fn test_trim_cpu_brand_strips_cpuid_padding() {
    assert_eq!(
        trim_cpu_brand("AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics  ").as_deref(),
        Some("AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics")
    );
    assert_eq!(trim_cpu_brand("   "), None);
    assert_eq!(trim_cpu_brand(""), None);
}

#[test]
fn test_is_ignored_sensor_label_filters_pmu_tcal() {
    assert!(is_ignored_sensor_label("PMU tcal"));
    assert!(is_ignored_sensor_label("pmu tcal"));
    assert!(is_ignored_sensor_label("  PMU tcal "));
    assert!(!is_ignored_sensor_label("PMU tdie10"));
    assert!(!is_ignored_sensor_label("NAND CH0 temp"));
}

#[test]
fn test_parse_windows_cache_records_counts_instances_and_hybrid_tiers() {
    fn make_cache_record(level: u8, cache_type: u32, size_bytes: u32) -> Vec<u8> {
        let mut rec = vec![0u8; 48];
        rec[0..4].copy_from_slice(&2u32.to_le_bytes()); // RelationCache = 2
        rec[4..8].copy_from_slice(&48u32.to_le_bytes());
        rec[8] = level;
        rec[9] = 8; // associativity
        rec[10..12].copy_from_slice(&64u16.to_le_bytes()); // line size
        rec[12..16].copy_from_slice(&size_bytes.to_le_bytes());
        rec[16..20].copy_from_slice(&cache_type.to_le_bytes());
        rec
    }

    // Simulate two cores with identical L1d (32 KB), L1i (32 KB), L2 (1 MB), and one
    // shared L3 (16 MB), deliberately out of level/type order to test sorting & counting.
    let mut buf = Vec::new();
    buf.extend(make_cache_record(3, 0, 16 * 1024 * 1024)); // L3 Unified 16M (shared)
    buf.extend(make_cache_record(1, 1, 32 * 1024)); // L1i 32K (core 0)
    buf.extend(make_cache_record(1, 2, 32 * 1024)); // L1d 32K (core 0)
    buf.extend(make_cache_record(2, 0, 1024 * 1024)); // L2 Unified 1M (core 0)
    buf.extend(make_cache_record(1, 2, 32 * 1024)); // L1d 32K (core 1)
    buf.extend(make_cache_record(1, 1, 32 * 1024)); // L1i 32K (core 1)
    buf.extend(make_cache_record(2, 0, 1024 * 1024)); // L2 Unified 1M (core 1)

    assert_eq!(
        parse_windows_cache_records(&buf).as_deref(),
        Some("L1d: 2x32K, L1i: 2x32K, L2: 2x1M, L3: 16M")
    );

    // Hybrid CPU (4 P-cores + 8 E-cores): P-cores have 48K L1d / 32K L1i / 1.25M L2,
    // E-cores have 32K L1d / 64K L1i and two 2M L2 clusters, plus one shared 18M L3.
    let mut hybrid_buf = Vec::new();
    for _ in 0..4 {
        hybrid_buf.extend(make_cache_record(1, 2, 48 * 1024));
        hybrid_buf.extend(make_cache_record(1, 1, 32 * 1024));
        hybrid_buf.extend(make_cache_record(2, 0, 1280 * 1024));
    }
    for _ in 0..8 {
        hybrid_buf.extend(make_cache_record(1, 2, 32 * 1024));
        hybrid_buf.extend(make_cache_record(1, 1, 64 * 1024));
    }
    for _ in 0..2 {
        hybrid_buf.extend(make_cache_record(2, 0, 2048 * 1024));
    }
    hybrid_buf.extend(make_cache_record(3, 0, 18432 * 1024));

    assert_eq!(
        parse_windows_cache_records(&hybrid_buf).as_deref(),
        Some("L1d: 4x48K + 8x32K, L1i: 4x32K + 8x64K, L2: 4x1.25M + 2x2M, L3: 18M")
    );
    assert_eq!(parse_windows_cache_records(&[]), None);
}

#[test]
fn test_format_macos_cpu_cache_hybrid_and_homogeneous() {
    // Verbatim Apple M3 Pro: perflevel0 (6 P-cores: 128K L1d, 192K L1i, 16M L2
    // shared across 6 cores) + perflevel1 (6 E-cores: 64K L1d, 128K L1i, 4M L2 shared
    // across 6 cores).
    let m3_pro = [
        MacosPerfLevelCache {
            physical_cpus: 6,
            logical_cpus: 6,
            l1d_bytes: Some(131_072),
            l1i_bytes: Some(196_608),
            l2_bytes: Some(16_777_216),
            cpus_per_l2: Some(6),
            l3_bytes: None,
            cpus_per_l3: None,
        },
        MacosPerfLevelCache {
            physical_cpus: 6,
            logical_cpus: 6,
            l1d_bytes: Some(65_536),
            l1i_bytes: Some(131_072),
            l2_bytes: Some(4_194_304),
            cpus_per_l2: Some(6),
            l3_bytes: None,
            cpus_per_l3: None,
        },
    ];
    assert_eq!(
        format_macos_cpu_cache(&m3_pro).as_deref(),
        Some("L1d: 6x128K + 6x64K, L1i: 6x192K + 6x128K, L2: 16M + 4M")
    );

    // Multi-cluster Apple Silicon (e.g. M3 Max: 12 P-cores across two 6-core 16M L2
    // clusters + 4 E-cores sharing one 4M L2).
    let m3_max = [
        MacosPerfLevelCache {
            physical_cpus: 12,
            logical_cpus: 12,
            l1d_bytes: Some(131_072),
            l1i_bytes: Some(196_608),
            l2_bytes: Some(16_777_216),
            cpus_per_l2: Some(6),
            l3_bytes: None,
            cpus_per_l3: None,
        },
        MacosPerfLevelCache {
            physical_cpus: 4,
            logical_cpus: 4,
            l1d_bytes: Some(65_536),
            l1i_bytes: Some(131_072),
            l2_bytes: Some(4_194_304),
            cpus_per_l2: Some(4),
            l3_bytes: None,
            cpus_per_l3: None,
        },
    ];
    assert_eq!(
        format_macos_cpu_cache(&m3_max).as_deref(),
        Some("L1d: 12x128K + 4x64K, L1i: 12x192K + 4x128K, L2: 2x16M + 4M")
    );

    // Homogeneous Intel Mac with SMT (8 physical / 16 logical, 2 threads per L2, 16 per L3).
    let intel_smt = [MacosPerfLevelCache {
        physical_cpus: 8,
        logical_cpus: 16,
        l1d_bytes: Some(32_768),
        l1i_bytes: Some(32_768),
        l2_bytes: Some(262_144),
        cpus_per_l2: Some(2),
        l3_bytes: Some(16_777_216),
        cpus_per_l3: Some(16),
    }];
    assert_eq!(
        format_macos_cpu_cache(&intel_smt).as_deref(),
        Some("L1d: 8x32K, L1i: 8x32K, L2: 8x256K, L3: 16M")
    );
}

#[test]
fn test_cpu_cache_in_linux_smt_and_hybrid() {
    let root = std::env::temp_dir().join(format!("retch-cpucache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);

    let write_index = |cpu: u32, idx: u32, level: u32, kind: &str, size: &str, shared: &str| {
        let dir = root.join(format!("cpu{cpu}/cache/index{idx}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("level"), format!("{level}\n")).unwrap();
        std::fs::write(dir.join("type"), format!("{kind}\n")).unwrap();
        std::fs::write(dir.join("size"), format!("{size}\n")).unwrap();
        std::fs::write(dir.join("shared_cpu_list"), format!("{shared}\n")).unwrap();
    };

    // 2 SMT P-cores (cpu0..cpu3 in pairs "0-1" and "2-3") + 2 E-cores (cpu4, cpu5
    // sharing L2 "4-5"), all sharing one 18M L3 ("0-5"). Also create a non-CPU
    // directory (`cpufreq`) to ensure non-cpu<N> entries are ignored.
    std::fs::create_dir_all(root.join("cpufreq")).unwrap();
    for (core, shared_pair) in [(0u32, "0-1"), (1u32, "2-3")] {
        for thread in [core * 2, core * 2 + 1] {
            write_index(thread, 0, 1, "Data", "48K", shared_pair);
            write_index(thread, 1, 1, "Instruction", "32K", shared_pair);
            write_index(thread, 2, 2, "Unified", "1280K", shared_pair);
            write_index(thread, 3, 3, "Unified", "18M", "0-5");
        }
    }
    for e_cpu in [4u32, 5u32] {
        let own = format!("{e_cpu}");
        write_index(e_cpu, 0, 1, "Data", "32K", &own);
        write_index(e_cpu, 1, 1, "Instruction", "64K", &own);
        write_index(e_cpu, 2, 2, "Unified", "2048K", "4-5");
        write_index(e_cpu, 3, 3, "Unified", "18M", "0-5");
    }

    assert_eq!(
        cpu_cache_in(&root).as_deref(),
        Some("L1d: 2x48K + 2x32K, L1i: 2x32K + 2x64K, L2: 2x1.25M + 2M, L3: 18M")
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_format_cpu_cache_entries_fractional_mib() {
    // Verbatim cache hierarchy from Intel Core i7-1260P (Alder Lake P-core):
    // L1d = 48K, L1i = 32K, L2 = 1280K (1.25 MiB), L3 = 18432K (18 MiB).
    // Regression test: fractional MiB caches must format with a single "M" unit
    // ("1.25M") and strip trailing decimal zeros ("1.5M", not "1.50M" or "1.50MM").
    let alder_lake = [
        (1, "Data", 48),
        (1, "Instruction", 32),
        (2, "Unified", 1280),
        (3, "Unified", 18432),
    ];
    assert_eq!(
        format_cpu_cache_entries(&alder_lake).as_deref(),
        Some("L1d: 48K, L1i: 32K, L2: 1.25M, L3: 18M")
    );

    let single_decimal = [(2, "Unified", 1536), (3, "Unified", 2560)];
    assert_eq!(
        format_cpu_cache_entries(&single_decimal).as_deref(),
        Some("L2: 1.5M, L3: 2.5M")
    );
}

#[test]
fn test_parse_windows_processor_core_classes_hybrid_and_homogeneous() {
    fn make_core_record(efficiency_class: u8, mask: usize) -> Vec<u8> {
        let group_affinity_size = std::mem::size_of::<usize>() + 8;
        let rec_size = 32 + group_affinity_size;
        let mut rec = vec![0u8; rec_size];
        rec[0..4].copy_from_slice(&0u32.to_le_bytes()); // RelationProcessorCore = 0
        rec[4..8].copy_from_slice(&(rec_size as u32).to_le_bytes());
        rec[9] = efficiency_class;
        rec[30..32].copy_from_slice(&1u16.to_le_bytes()); // GroupCount = 1
        rec[32..32 + std::mem::size_of::<usize>()].copy_from_slice(&mask.to_ne_bytes());
        rec
    }

    // Hybrid CPU: 4 P-cores with SMT (2 threads each = 8T, class 1) + 8 E-cores
    // without SMT (1 thread each = 8T, class 0) => "8P + 8E / 16T".
    let mut hybrid_buf = Vec::new();
    for i in 0..4 {
        hybrid_buf.extend(make_core_record(1, 0b11 << (i * 2)));
    }
    for i in 0..8 {
        hybrid_buf.extend(make_core_record(0, 1usize << (8 + i)));
    }
    assert_eq!(
        parse_windows_processor_core_classes(&hybrid_buf, 16).as_deref(),
        Some("8P + 8E / 16T")
    );
    assert_eq!(
        parse_windows_processor_cores(&hybrid_buf),
        (16, Some(12), Some("8P + 8E / 16T".to_string()))
    );

    // Homogeneous CPU (all class 0, 8 cores × 2 threads = 16T) => None.
    let mut homo_buf = Vec::new();
    for i in 0..8 {
        homo_buf.extend(make_core_record(0, 0b11 << (i * 2)));
    }
    assert_eq!(parse_windows_processor_core_classes(&homo_buf, 16), None);
    assert_eq!(
        parse_windows_processor_cores(&homo_buf),
        (16, Some(8), None)
    );
}

#[test]
fn test_windows_freq_range_khz() {
    // SMBIOS Type 4 present (3300 MHz base, 5125 MHz boost) + power info at 3300 MHz.
    assert_eq!(
        windows_freq_range_khz(Some((3300, 5125)), &[3300, 3300]),
        Some((3_300_000, 5_125_000))
    );
    // Hybrid power info with E-cores at 2600 MHz and P-cores at 3400 MHz widens the lower bound.
    assert_eq!(
        windows_freq_range_khz(Some((3400, 5200)), &[3400, 2600]),
        Some((2_600_000, 5_200_000))
    );
    // No SMBIOS (e.g. sandbox) and uniform nominal power speed => None (avoid fake equal range).
    assert_eq!(windows_freq_range_khz(None, &[3300, 3300]), None);
    // No SMBIOS, but hybrid power info has two distinct nominal speeds => Some.
    assert_eq!(
        windows_freq_range_khz(None, &[2600, 3400]),
        Some((2_600_000, 3_400_000))
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_detect_cpu_cache_returns_some_on_macos() {
    let s = detect_cpu_cache().expect("expected CPU cache info on macOS");
    assert!(
        s.contains("L1d:") && s.contains("L1i:") && s.contains("L2:"),
        "expected L1d/L1i/L2 cache labels on macOS, got: {s}"
    );
}

#[cfg(target_os = "windows")]
#[test]
fn test_detect_cpu_cache_returns_some_on_windows() {
    let s = detect_cpu_cache().expect("expected CPU cache info on Windows");
    assert!(
        s.contains("L1") || s.contains("L2") || s.contains("L3"),
        "expected cache level labels, got: {s}"
    );
}

#[test]
fn test_format_macos_os_and_chassis() {
    assert_eq!(
        format_macos_os(Some("27.2"), Some("26B123")).as_deref(),
        Some("macOS Golden Gate 27.2 (26B123)")
    );
    assert_eq!(
        format_macos_os(Some("26.1"), None).as_deref(),
        Some("macOS Tahoe 26.1")
    );
    assert_eq!(
        format_macos_os(Some("15.4"), Some("24E248")).as_deref(),
        Some("macOS Sequoia 15.4 (24E248)")
    );
    assert_eq!(format_macos_os(None, Some("26B123")), None);

    assert_eq!(
        classify_macos_chassis(
            Some("MacBook Pro"),
            Some("MacBook Pro (14-inch, Nov 2023)"),
            Some("Mac15,6"),
            true,
        )
        .as_deref(),
        Some("Laptop")
    );
    assert_eq!(
        classify_macos_chassis(Some("Mac Studio"), None, Some("Mac14,13"), false).as_deref(),
        Some("Mini PC")
    );
    assert_eq!(
        classify_macos_chassis(None, None, Some("iMac21,1"), false).as_deref(),
        Some("All-in-One")
    );
    assert_eq!(
        classify_macos_chassis(None, None, Some("Mac15,6"), false),
        None
    );
}

#[test]
fn test_format_memory_and_logical_disk_percentages() {
    let gb = 1024u64 * 1024 * 1024;
    assert_eq!(format_memory_usage(9 * gb, 18 * gb), "9.0 / 18.0 GB (50%)");
    assert_eq!(format_memory_usage(0, 0), "0.0 / 0.0 GB (0%)");
    assert_eq!(
        format_logical_disk("/", 1000 * gb, 490 * gb, "apfs"),
        "/ (apfs): 490.0 GB free / 1000.0 GB (51%)"
    );
}

#[test]
fn test_parse_launchd_and_editor_versions() {
    let embedded =
        b"\0\0<dict><key>CFBundleShortVersionString</key><string>7.0.0</string></dict>\0";
    assert_eq!(
        parse_embedded_launchd_version(embedded).as_deref(),
        Some("7.0.0")
    );
    assert_eq!(parse_embedded_launchd_version(b"no plist here"), None);

    assert_eq!(
        parse_editor_version_output("hx", "helix 25.07.1 (a05c151b)\n").as_deref(),
        Some("hx 25.07.1")
    );
    assert_eq!(
        parse_editor_version_output("nvim", "NVIM v0.11.0\nBuild type: Release\n").as_deref(),
        Some("nvim 0.11.0")
    );
    assert_eq!(parse_editor_version_output("hx", "unknown"), None);
}

#[test]
fn test_linux_os_init_chassis_and_efi_bootmgr_helpers() {
    let os_release = "\
NAME=\"Fedora Linux\"
VERSION=\"44 (Workstation Edition)\"
PRETTY_NAME=\"Fedora Linux 44 (Workstation Edition)\"
ID=fedora
";
    assert_eq!(
        parse_os_release_pretty_name(os_release).as_deref(),
        Some("Linux (Fedora Linux 44 (Workstation Edition))")
    );
    assert_eq!(parse_os_release_pretty_name("ID=fedora\n"), None);

    assert_eq!(
        parse_systemd_shared_lib_version(&[
            "libsystemd-core-259.10-1.fc44.so",
            "libsystemd-shared-259.10-1.fc44.so"
        ])
        .as_deref(),
        Some("259.10-1.fc44")
    );
    assert_eq!(parse_systemd_shared_lib_version(&["libc.so.6"]), None);

    assert!(is_known_init_daemon("systemd"));
    assert!(is_known_init_daemon("openrc-init"));
    assert!(!is_known_init_daemon("exe"));
    assert!(!is_known_init_daemon("bwrap"));

    assert_eq!(dmi_chassis_label(10), Some("Laptop"));
    assert_eq!(dmi_chassis_label(31), Some("Convertible"));
    assert_eq!(dmi_chassis_label(32), Some("Detachable"));
    assert_eq!(dmi_chassis_label(999), None);

    // LoaderInfo efivar: 4-byte attributes + UTF-16LE "GRUB 2.12\0"
    let mut loader_var = vec![0x06, 0x00, 0x00, 0x00];
    for u in "GRUB 2.12\0".encode_utf16() {
        loader_var.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(
        parse_efi_utf16le_var(&loader_var).as_deref(),
        Some("GRUB 2.12")
    );

    // Boot0000 efivar: 4-byte efivar attrs + 4-byte load_option attrs + 2-byte fp_len
    // + UTF-16LE "Fedora\0" + Media File Path node (type 4, subtype 4) "\EFI\fedora\shimx64.efi\0"
    let path_str = "\\EFI\\fedora\\shimx64.efi\0";
    let path_bytes: Vec<u8> = path_str
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let node_len = (4 + path_bytes.len()) as u16;
    let mut boot_var = vec![0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
    boot_var.extend_from_slice(&node_len.to_le_bytes());
    for u in "Fedora\0".encode_utf16() {
        boot_var.extend_from_slice(&u.to_le_bytes());
    }
    boot_var.push(4);
    boot_var.push(4);
    boot_var.extend_from_slice(&node_len.to_le_bytes());
    boot_var.extend_from_slice(&path_bytes);

    let (desc, fp) = parse_efi_boot_option(&boot_var).expect("valid EFI_LOAD_OPTION");
    assert_eq!(desc, "Fedora");
    assert_eq!(fp.as_deref(), Some("\\EFI\\fedora\\shimx64.efi"));
    assert_eq!(
        format_efi_bootmgr(Some("GRUB 2.12"), Some((desc.as_str(), fp.as_deref()))).as_deref(),
        Some("GRUB 2.12 (Fedora - \\EFI\\fedora\\shimx64.efi)")
    );
}

#[test]
fn test_civil_to_epoch_secs_and_iso8601_offsets() {
    // Unix epoch in UTC (+00:00)
    assert_eq!(civil_to_epoch_secs(1970, 1, 1, 0, 0, 0), Some(0));
    assert_eq!(
        format_local_iso8601(0, 1970, 1, 1, 0, 0, 0).as_deref(),
        Some("1970-01-01T00:00:00+00:00")
    );

    // Negative offset crossing midnight backward (America/Los_Angeles -08:00)
    assert_eq!(
        format_local_iso8601(0, 1969, 12, 31, 16, 0, 0).as_deref(),
        Some("1969-12-31T16:00:00-08:00")
    );

    // Positive whole-hour, half-hour, quarter-hour, and extreme offsets
    assert_eq!(
        format_local_iso8601(1_700_000_000, 2023, 11, 15, 3, 43, 20).as_deref(),
        Some("2023-11-15T03:43:20+05:30")
    );
    assert_eq!(
        format_local_iso8601(1_700_000_000, 2023, 11, 15, 3, 58, 20).as_deref(),
        Some("2023-11-15T03:58:20+05:45")
    );
    assert_eq!(
        format_local_iso8601(1_700_000_000, 2023, 11, 15, 12, 13, 20).as_deref(),
        Some("2023-11-15T12:13:20+14:00")
    );

    // Leap day (2024-02-29T00:00:00Z = 1_709_164_800)
    assert_eq!(
        civil_to_epoch_secs(2024, 2, 29, 0, 0, 0),
        Some(1_709_164_800)
    );
    assert_eq!(
        format_local_iso8601(1_709_164_800, 2024, 2, 29, 0, 0, 0).as_deref(),
        Some("2024-02-29T00:00:00+00:00")
    );

    // Leap second clamped to :59 cleanly without failing
    assert_eq!(
        format_local_iso8601(1_700_000_039, 2023, 11, 14, 22, 13, 60).as_deref(),
        Some("2023-11-14T22:13:59+00:00")
    );

    // Invalid fields / offsets >= 24 hours rejected
    assert_eq!(civil_to_epoch_secs(2024, 0, 1, 0, 0, 0), None);
    assert_eq!(civil_to_epoch_secs(2024, 13, 1, 0, 0, 0), None);
    assert_eq!(civil_to_epoch_secs(2024, 1, 32, 0, 0, 0), None);
    assert_eq!(civil_to_epoch_secs(2024, 1, 1, 24, 0, 0), None);
    assert_eq!(civil_to_epoch_secs(2024, 1, 1, 0, 60, 0), None);
    assert_eq!(civil_to_epoch_secs(2024, 1, 1, 0, 0, 61), None);
    assert_eq!(format_local_iso8601(0, 1970, 1, 2, 0, 0, 0), None);
    assert_eq!(format_local_iso8601(0, 1969, 12, 31, 0, 0, 0), None);
    assert_eq!(format_local_iso8601(0, -1, 1, 1, 0, 0, 0), None);
}

#[test]
fn test_format_boot_time_produces_iso8601() {
    let formatted = format_boot_time(1_700_000_000);
    assert_eq!(formatted.len(), 25, "unexpected format: {formatted}");
    assert_eq!(&formatted[10..11], "T", "missing T: {formatted}");
    assert!(
        matches!(&formatted[19..20], "+" | "-"),
        "missing offset sign: {formatted}"
    );
    assert_eq!(&formatted[22..23], ":", "missing offset colon: {formatted}");
}

#[test]
fn test_parse_cpu_list_range() {
    assert_eq!(parse_cpu_list_range("0-1"), vec![0, 1]);
    assert_eq!(parse_cpu_list_range("0,12\n"), vec![0, 12]);
    assert_eq!(parse_cpu_list_range("0-2,8-9"), vec![0, 1, 2, 8, 9]);
    assert_eq!(parse_cpu_list_range("7"), vec![7]);
    assert!(parse_cpu_list_range("3-1").is_empty());
    assert!(parse_cpu_list_range("ff00").is_empty());
}

#[test]
fn test_parse_linux_cpuinfo() {
    let x86_smt = "\
processor\t: 0
vendor_id\t: AuthenticAMD
model name\t: AMD Ryzen 9 7950X 16-Core Processor  
physical id\t: 0
core id\t\t: 0

processor\t: 1
vendor_id\t: AuthenticAMD
model name\t: AMD Ryzen 9 7950X 16-Core Processor  
physical id\t: 0
core id\t\t: 1

processor\t: 2
vendor_id\t: AuthenticAMD
model name\t: AMD Ryzen 9 7950X 16-Core Processor  
physical id\t: 0
core id\t\t: 0
";
    assert_eq!(
        parse_linux_cpuinfo(x86_smt),
        Some((
            Some("AMD Ryzen 9 7950X 16-Core Processor".to_string()),
            3,
            Some(2)
        ))
    );

    let arm64 = "\
processor\t: 0
BogoMIPS\t: 48.00
CPU implementer\t: 0x41
CPU part\t: 0xd0c

processor\t: 1
BogoMIPS\t: 48.00
CPU implementer\t: 0x41
CPU part\t: 0xd0c
";
    assert_eq!(parse_linux_cpuinfo(arm64), Some((None, 2, Some(2))));
    assert_eq!(parse_linux_cpuinfo(""), None);
}

#[test]
fn test_format_local_datetime_layout() {
    let formatted = format_local_datetime(1_700_000_000).unwrap();
    // Expect `YYYY-MM-DD HH:MM:SS ±HH:MM` (26 chars).
    assert_eq!(formatted.len(), 26, "unexpected format: {formatted}");
    assert_eq!(&formatted[10..11], " ", "missing space: {formatted}");
    assert_eq!(&formatted[19..20], " ", "missing offset space: {formatted}");
    assert!(
        matches!(&formatted[20..21], "+" | "-"),
        "missing offset sign: {formatted}"
    );
    assert_eq!(&formatted[23..24], ":", "missing offset colon: {formatted}");
}

#[test]
fn test_format_top_processes_ranking_and_memory() {
    let entries = vec![
        ("idle-worker".to_string(), 50, 5.0_f32, 800 * 1024 * 1024),
        ("chrome".to_string(), 200, 12.5_f32, 1_500_000_000),
        ("firefox".to_string(), 100, 12.5_f32, 2_000_000_000),
        ("rust-analyzer".to_string(), 300, 42.25_f32, 512 * 1024),
        ("cat".to_string(), 10, 0.0_f32, 512),
    ];
    assert_eq!(
        format_top_processes(&entries, 3),
        vec![
            "rust-analyzer (300) - 42.2% CPU, 512.0 KiB".to_string(),
            "firefox (100) - 12.5% CPU, 1.9 GiB".to_string(),
            "chrome (200) - 12.5% CPU, 1.4 GiB".to_string(),
        ]
    );
}

#[test]
fn test_needs_active_interface_covers_net_and_net_io() {
    assert!(needs_active_interface(true, false));
    assert!(needs_active_interface(false, true));
    assert!(needs_active_interface(true, true));
    assert!(!needs_active_interface(false, false));
}

#[test]
fn test_collect_net_io_only_resolves_active_interface_without_enumerating_networks() {
    let info = SystemInfo::collect(CollectOptions {
        fields: Some(vec!["net-io".into()]),
        ..Default::default()
    })
    .unwrap();
    assert!(info.networks.is_empty());
    assert!(info.local_ip.is_none());

    if let Some(expected) = crate::network::detect_active_interface_and_local_ip().1 {
        if crate::io::sample_net_io()
            .iter()
            .any(|c| c.device == expected)
        {
            assert_eq!(info.active_interface.as_deref(), Some(expected.as_str()));
            assert_eq!(info.net_io.len(), 1);
            assert!(
                info.net_io[0].starts_with(&format!("{expected} RX:")),
                "unexpected net-io line: {:?}",
                info.net_io
            );
        }
    }
}

#[test]
fn test_collect_process_backed_fields_without_sysinfo_table() {
    let info = collect_fields(&["procs", "top", "shell", "terminal", "wm"]);
    assert!(info.processes > 0, "expected processes > 0");
    assert!(!info.top.is_empty(), "expected non-empty top list");
    if cfg!(target_os = "macos") {
        assert!(info.wm.is_some(), "expected macOS wm");
    }
}

#[test]
fn collect_with_state_reuses_baselines_for_fast_second_tick() {
    let opts = || CollectOptions {
        fields: Some(vec![
            "cpu-usage".into(),
            "disk-io".into(),
            "net-io".into(),
            "npu-usage".into(),
            "top".into(),
        ]),
        ..Default::default()
    };
    let mut state = CollectState::new();
    let first = SystemInfo::collect_with_state(opts(), &mut state).unwrap();
    assert!(state.has_cpu_baseline());
    assert!(state.has_disk_io_baseline());
    assert!(state.has_net_io_baseline());
    if !first.npu_usage.is_empty() {
        assert!(state.has_npu_usage_baseline());
    }
    assert!(state.has_top_baseline());

    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + std::time::Duration::from_millis(25));
    let t0 = std::time::Instant::now();
    let second = SystemInfo::collect_with_state(opts(), &mut state).unwrap();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < sysinfo::MINIMUM_CPU_UPDATE_INTERVAL,
        "second tick with reused CollectState slept for baseline ({elapsed:?})"
    );
    assert!(
        !second.top.is_empty(),
        "expected non-empty top list on reused state"
    );
    if !first.npu_usage.is_empty() {
        assert!(!second.npu_usage.is_empty());
        assert!(state.has_npu_usage_baseline());
    }
}

#[test]
fn collect_with_state_clears_unrequested_baselines() {
    let mut state = CollectState::new();
    let first = SystemInfo::collect_with_state(
        CollectOptions {
            fields: Some(vec![
                "cpu-usage".into(),
                "disk-io".into(),
                "net-io".into(),
                "npu-usage".into(),
                "top".into(),
            ]),
            ..Default::default()
        },
        &mut state,
    )
    .unwrap();
    assert!(state.has_cpu_baseline());
    assert!(state.has_disk_io_baseline());
    assert!(state.has_net_io_baseline());
    if !first.npu_usage.is_empty() {
        assert!(state.has_npu_usage_baseline());
    }
    assert!(state.has_top_baseline());

    let _ = SystemInfo::collect_with_state(
        CollectOptions {
            fields: Some(vec!["os".into()]),
            ..Default::default()
        },
        &mut state,
    )
    .unwrap();
    assert!(!state.has_cpu_baseline());
    assert!(!state.has_disk_io_baseline());
    assert!(!state.has_net_io_baseline());
    assert!(!state.has_npu_usage_baseline());
    assert!(!state.has_top_baseline());

    // `clear()` resets all baselines explicitly.
    let _ = SystemInfo::collect_with_state(
        CollectOptions {
            fields: Some(vec!["cpu-usage".into(), "top".into()]),
            ..Default::default()
        },
        &mut state,
    )
    .unwrap();
    assert!(state.has_cpu_baseline());
    assert!(state.has_top_baseline());
    state.clear();
    assert!(!state.has_cpu_baseline());
    assert!(!state.has_disk_io_baseline());
    assert!(!state.has_net_io_baseline());
    assert!(!state.has_npu_usage_baseline());
    assert!(!state.has_top_baseline());
}

#[test]
fn finish_npu_usage_sample_restores_baseline_on_failed_resample() {
    let mut state = CollectState::new();
    let before = crate::npu_usage::NpuUsageSample::dummy_for_test();
    let lines = finish_npu_usage_sample(before, None, Some(&mut state));
    assert!(lines.is_empty());
    assert!(
        state.has_npu_usage_baseline(),
        "failed NPU resample must restore prior baseline into CollectState"
    );

    let before2 = crate::npu_usage::NpuUsageSample::dummy_for_test();
    let after2 = crate::npu_usage::NpuUsageSample::dummy_for_test();
    let _ = finish_npu_usage_sample(before2, Some(after2), Some(&mut state));
    assert!(state.has_npu_usage_baseline());
}

#[test]
fn hybrid_cores_from_intel_pmu_validates_disjoint_full_coverage() {
    let base = std::env::temp_dir().join(format!("retch-intel-pmu-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);

    // Asymmetric P/E: 8 P-threads (0-7) + 12 E-threads (8-19) = 20T
    let valid = base.join("valid");
    std::fs::create_dir_all(valid.join("cpu_core")).unwrap();
    std::fs::create_dir_all(valid.join("cpu_atom")).unwrap();
    std::fs::write(valid.join("cpu_core/cpus"), "0-7\n").unwrap();
    std::fs::write(valid.join("cpu_atom/cpus"), "8-19\n").unwrap();
    assert_eq!(
        hybrid_cores_from_intel_pmu(&valid, 20).as_deref(),
        Some("8P + 12E / 20T")
    );
    // Count mismatch (e.g. 3-tier Meteor Lake with extra LP E-cores) falls back to None.
    assert_eq!(hybrid_cores_from_intel_pmu(&valid, 22), None);

    // Overlapping CPU IDs rejected.
    let overlap = base.join("overlap");
    std::fs::create_dir_all(overlap.join("cpu_core")).unwrap();
    std::fs::create_dir_all(overlap.join("cpu_atom")).unwrap();
    std::fs::write(overlap.join("cpu_core/cpus"), "0-7\n").unwrap();
    std::fs::write(overlap.join("cpu_atom/cpus"), "6-13\n").unwrap();
    assert_eq!(hybrid_cores_from_intel_pmu(&overlap, 16), None);

    // Missing cpu_atom returns None.
    let missing = base.join("missing");
    std::fs::create_dir_all(missing.join("cpu_core")).unwrap();
    std::fs::write(missing.join("cpu_core/cpus"), "0-7\n").unwrap();
    assert_eq!(hybrid_cores_from_intel_pmu(&missing, 8), None);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn hybrid_cores_in_with_groups_samples_smt_representatives() {
    // 4 SMT P-cores (8T at 5.2 GHz) + 8 SMT E-cores (16T at 3.8 GHz) = 24T.
    // Deliberately asymmetric so P/E swaps are caught.
    let mut policies: Vec<(u64, Option<&str>)> = vec![(5_200_000, None); 8];
    policies.extend(vec![(3_800_000, None); 16]);
    let root = fake_cpufreq("smt-amd-hybrid", &policies);
    let groups: Vec<(usize, usize)> = (0..12).map(|c| (c * 2, 2)).collect();
    assert_eq!(
        hybrid_cores_in_with_groups(&root, 24, Some(&groups)).as_deref(),
        Some("8P + 16E / 24T")
    );
    // Cluster policies ignore core_groups and still read affected_cpus.
    let cluster = fake_cpufreq(
        "smt-cluster-fallback",
        &[
            (4_800_000, Some("0 1 2 3\n")),
            (3_400_000, Some("4 5 6 7 8 9 10 11\n")),
        ],
    );
    let bad_groups = [(0, 2), (2, 2), (4, 8)];
    assert_eq!(
        hybrid_cores_in_with_groups(&cluster, 12, Some(&bad_groups)).as_deref(),
        Some("4P + 8E / 12T")
    );
    // Missing policy directory in contiguous range returns None.
    let _ = std::fs::remove_dir_all(root.join("policy2"));
    assert_eq!(hybrid_cores_in_with_groups(&root, 24, Some(&groups)), None);

    // Non-contiguous policy naming falls back cleanly to per-policy scan.
    let non_contig = fake_cpufreq("smt-noncontig", &[(5_000_000, None); 4]);
    std::fs::rename(non_contig.join("policy0"), non_contig.join("policy100")).unwrap();
    let _ = std::fs::write(non_contig.join("policy100/cpuinfo_max_freq"), "3000000\n");
    std::fs::write(non_contig.join("policy1/cpuinfo_max_freq"), "3000000\n").unwrap();
    assert_eq!(
        hybrid_cores_in_with_groups(&non_contig, 4, Some(&[(0, 2), (2, 2)])).as_deref(),
        Some("2P + 2E / 4T")
    );

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&cluster);
    let _ = std::fs::remove_dir_all(&non_contig);
}

#[test]
fn parse_linux_cpuinfo_detailed_builds_core_groups_when_complete() {
    let x86_smt = "\
processor\t: 0
model name\t: Example x86 CPU
physical id\t: 0
core id\t\t: 0

processor\t: 1
model name\t: Example x86 CPU
physical id\t: 0
core id\t\t: 1

processor\t: 2
model name\t: Example x86 CPU
physical id\t: 0
core id\t\t: 0
";
    let ci = parse_linux_cpuinfo_detailed(x86_smt).expect("x86 cpuinfo");
    assert_eq!(ci.brand.as_deref(), Some("Example x86 CPU"));
    assert_eq!(ci.logical, 3);
    assert_eq!(ci.physical, Some(2));
    assert_eq!(ci.core_groups, Some(vec![(0, 2), (1, 1)]));

    let arm64 = "\
processor\t: 0
CPU implementer\t: 0x41
CPU part\t: 0xd0c

processor\t: 1
CPU implementer\t: 0x41
CPU part\t: 0xd0c
";
    let ci_arm = parse_linux_cpuinfo_detailed(arm64).expect("arm64 cpuinfo");
    assert_eq!(ci_arm.brand, None);
    assert_eq!(ci_arm.logical, 2);
    assert_eq!(ci_arm.physical, Some(2));
    assert_eq!(ci_arm.core_groups, None);
}

#[test]
fn parse_linux_meminfo_summary_matches_sysinfo_math() {
    let modern = "\
MemTotal:       32768000 kB
MemFree:         8000000 kB
MemAvailable:   20000000 kB
Buffers:          500000 kB
Cached:          9000000 kB
Shmem:            400000 kB
SReclaimable:    1200000 kB
SwapTotal:       8388608 kB
SwapFree:        6291456 kB
";
    let s = parse_linux_meminfo_summary(modern).expect("modern meminfo");
    assert_eq!(s.mem_total, 32_768_000 * 1024);
    assert_eq!(s.mem_used, 12_768_000 * 1024);
    assert_eq!(s.swap_total, 8_388_608 * 1024);
    assert_eq!(s.swap_used, 2_097_152 * 1024);

    // Pre-3.14 kernel without MemAvailable subtracts Shmem (matching sysinfo).
    let legacy = "\
MemTotal:       1000 kB
MemFree:         200 kB
Buffers:         100 kB
Cached:          250 kB
Shmem:            50 kB
SReclaimable:     80 kB
SwapTotal:         0 kB
SwapFree:          0 kB
";
    let l = parse_linux_meminfo_summary(legacy).expect("legacy meminfo");
    assert_eq!(l.mem_total, 1000 * 1024);
    assert_eq!(l.mem_used, (1000 - (200 + 100 + 250 + 80 - 50)) * 1024);
    assert_eq!(l.swap_total, 0);
    assert_eq!(l.swap_used, 0);

    // Available > Total clamps used to 0; missing MemTotal returns None.
    let overflow = "MemTotal: 100 kB\nMemAvailable: 200 kB\n";
    let o = parse_linux_meminfo_summary(overflow).expect("clamped");
    assert_eq!(o.mem_used, 0);
    assert_eq!(parse_linux_meminfo_summary("MemFree: 100 kB\n"), None);
}

#[cfg(target_os = "linux")]
#[test]
fn live_linux_meminfo_and_uname_match_sysinfo() {
    let mem = read_linux_meminfo_summary().expect("read_linux_meminfo_summary");
    let sys = System::new_with_specifics(
        sysinfo::RefreshKind::nothing().with_memory(sysinfo::MemoryRefreshKind::everything()),
    )
    .expect("System::new");
    assert_eq!(mem.mem_total, sys.total_memory());
    assert_eq!(mem.swap_total, sys.total_swap());

    let (kernel, host) = read_linux_uname().expect("read_linux_uname");
    assert_eq!(Some(kernel), System::kernel_version().ok());
    assert_eq!(Some(host), System::host_name().ok());
}

#[test]
fn should_run_inline_handles_linux_short_standard_and_non_linux() {
    let short_opts = CollectOptions {
        fields: Some(
            [
                "os", "kernel", "host", "cpu", "gpu", "memory", "disk", "net",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        ),
        ..Default::default()
    };
    assert!(should_run_inline(true, &short_opts, 3, false));
    assert!(!should_run_inline(false, &short_opts, 3, false));

    let tiny_opts = CollectOptions {
        fields: Some(vec!["os".into(), "cpu".into()]),
        ..Default::default()
    };
    assert!(should_run_inline(false, &tiny_opts, 1, false));
    assert!(should_run_inline(true, &tiny_opts, 1, false));

    // Standard/long/full/unfiltered/heavy always stay parallel.
    assert!(!should_run_inline(true, &short_opts, 3, true));
    let long_opts = CollectOptions {
        long: true,
        ..short_opts.clone()
    };
    assert!(!should_run_inline(true, &long_opts, 3, false));
    let full_opts = CollectOptions {
        full: true,
        ..short_opts.clone()
    };
    assert!(!should_run_inline(true, &full_opts, 3, false));
    assert!(!should_run_inline(
        true,
        &CollectOptions::default(),
        0,
        false
    ));
    let with_wifi = CollectOptions {
        fields: Some(vec!["os".into(), "wifi".into()]),
        ..Default::default()
    };
    assert!(!should_run_inline(true, &with_wifi, 0, false));
}
