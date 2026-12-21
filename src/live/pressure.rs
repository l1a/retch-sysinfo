// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux Pressure Stall Information (PSI) parsing and live sampling.

use serde::{Deserialize, Serialize};

/// Moving-average stall percentages and cumulative stall time for a PSI series.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PsiAverages {
    /// 10-second moving average stall percentage (`0.0..=100.0`).
    pub avg10: f32,
    /// 60-second moving average stall percentage (`0.0..=100.0`).
    pub avg60: f32,
    /// 300-second moving average stall percentage (`0.0..=100.0`).
    pub avg300: f32,
    /// Cumulative stall time in microseconds.
    pub total_us: u64,
}

/// Pressure Stall Information (PSI) snapshot for a single kernel resource.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PsiResource {
    /// Share of time in which at least one task was stalled waiting on the resource.
    pub some: PsiAverages,
    /// Share of time in which all non-idle tasks were stalled; omitted on kernels that do not expose `full` for CPU.
    pub full: Option<PsiAverages>,
}

/// System-wide Linux Pressure Stall Information (PSI) across CPU, memory, and I/O.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PressureSnapshot {
    /// CPU pressure stall readings from `/proc/pressure/cpu`.
    pub cpu: Option<PsiResource>,
    /// Memory pressure stall readings from `/proc/pressure/memory`.
    pub memory: Option<PsiResource>,
    /// I/O pressure stall readings from `/proc/pressure/io`.
    pub io: Option<PsiResource>,
}

#[cfg(any(target_os = "linux", test))]
fn parse_psi_line(rest: &str) -> Option<PsiAverages> {
    let mut avg10: Option<f32> = None;
    let mut avg60: Option<f32> = None;
    let mut avg300: Option<f32> = None;
    let mut total_us: Option<u64> = None;

    for token in rest.split_whitespace() {
        let (key, val) = token.split_once('=')?;
        match key {
            "avg10" => {
                let parsed = val.parse::<f32>().ok()?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return None;
                }
                avg10 = Some(parsed);
            }
            "avg60" => {
                let parsed = val.parse::<f32>().ok()?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return None;
                }
                avg60 = Some(parsed);
            }
            "avg300" => {
                let parsed = val.parse::<f32>().ok()?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return None;
                }
                avg300 = Some(parsed);
            }
            "total" => {
                total_us = Some(val.parse::<u64>().ok()?);
            }
            _ => {}
        }
    }

    Some(PsiAverages {
        avg10: avg10?,
        avg60: avg60?,
        avg300: avg300?,
        total_us: total_us?,
    })
}

/// Parses the contents of a Linux `/proc/pressure/{cpu,memory,io}` file.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_psi_file(content: &str) -> Option<PsiResource> {
    let mut some: Option<PsiAverages> = None;
    let mut full: Option<PsiAverages> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("some ") {
            if let Some(parsed) = parse_psi_line(rest) {
                some = Some(parsed);
            }
        } else if let Some(rest) = trimmed.strip_prefix("full ") {
            if let Some(parsed) = parse_psi_line(rest) {
                full = Some(parsed);
            }
        }
    }

    Some(PsiResource { some: some?, full })
}

/// Samples Linux `/proc/pressure/{cpu,memory,io}` when available.
pub(crate) fn sample_pressure_live() -> Option<PressureSnapshot> {
    #[cfg(target_os = "linux")]
    {
        let mut buf = Vec::with_capacity(512);
        let mut read_psi = |path: &str| {
            let mut file = std::fs::File::open(path).ok()?;
            let n = crate::live::read_single_record_from_open(&mut file, &mut buf, 512).ok()?;
            parse_linux_psi_file(&String::from_utf8_lossy(&buf[..n]))
        };
        let cpu = read_psi("/proc/pressure/cpu");
        let memory = read_psi("/proc/pressure/memory");
        let io = read_psi("/proc/pressure/io");
        if cpu.is_none() && memory.is_none() && io.is_none() {
            None
        } else {
            Some(PressureSnapshot { cpu, memory, io })
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_linux_psi_fixtures() {
        let cpu = "some avg10=0.00 avg60=0.00 avg300=0.00 total=1461222\n\
                   full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(
            parse_linux_psi_file(cpu),
            Some(PsiResource {
                some: PsiAverages {
                    avg10: 0.0,
                    avg60: 0.0,
                    avg300: 0.0,
                    total_us: 1_461_222,
                },
                full: Some(PsiAverages {
                    avg10: 0.0,
                    avg60: 0.0,
                    avg300: 0.0,
                    total_us: 0,
                }),
            })
        );

        let memory = "some avg10=0.00 avg60=0.00 avg300=0.00 total=2\n\
                      full avg10=0.00 avg60=0.00 avg300=0.00 total=2\n";
        assert_eq!(
            parse_linux_psi_file(memory),
            Some(PsiResource {
                some: PsiAverages {
                    avg10: 0.0,
                    avg60: 0.0,
                    avg300: 0.0,
                    total_us: 2,
                },
                full: Some(PsiAverages {
                    avg10: 0.0,
                    avg60: 0.0,
                    avg300: 0.0,
                    total_us: 2,
                }),
            })
        );

        let io = "some avg10=0.00 avg60=0.17 avg300=0.27 total=7116434\n\
                  full avg10=0.00 avg60=0.17 avg300=0.27 total=6858573\n\
                  extra_ignored foo=bar\n";
        assert_eq!(
            parse_linux_psi_file(io),
            Some(PsiResource {
                some: PsiAverages {
                    avg10: 0.0,
                    avg60: 0.17,
                    avg300: 0.27,
                    total_us: 7_116_434,
                },
                full: Some(PsiAverages {
                    avg10: 0.0,
                    avg60: 0.17,
                    avg300: 0.27,
                    total_us: 6_858_573,
                }),
            })
        );
    }

    #[test]
    fn parse_linux_psi_legacy_cpu_without_full_line() {
        let legacy = "some avg10=1.25 avg60=0.50 avg300=0.10 total=42000\n";
        assert_eq!(
            parse_linux_psi_file(legacy),
            Some(PsiResource {
                some: PsiAverages {
                    avg10: 1.25,
                    avg60: 0.5,
                    avg300: 0.1,
                    total_us: 42_000,
                },
                full: None,
            })
        );
    }

    #[test]
    fn parse_linux_psi_rejects_invalid_inputs() {
        assert_eq!(parse_linux_psi_file(""), None);
        assert_eq!(
            parse_linux_psi_file("full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
            None
        );
        assert_eq!(
            parse_linux_psi_file("some avg10=0.00 avg60=0.00 total=10\n"),
            None
        );
        assert_eq!(
            parse_linux_psi_file("some avg10=-0.10 avg60=0.00 avg300=0.00 total=10\n"),
            None
        );
        assert_eq!(
            parse_linux_psi_file("some avg10=NaN avg60=0.00 avg300=0.00 total=10\n"),
            None
        );
        assert_eq!(
            parse_linux_psi_file("some avg10=inf avg60=0.00 avg300=0.00 total=10\n"),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sample_pressure_live_reads_cpu_when_proc_pressure_exists() {
        if std::path::Path::new("/proc/pressure/cpu").exists() {
            let snap =
                sample_pressure_live().expect("pressure snapshot when /proc/pressure/cpu exists");
            let cpu = snap.cpu.expect("cpu PSI reading");
            assert!(cpu.some.avg10.is_finite() && cpu.some.avg10 >= 0.0);
            assert!(cpu.some.avg60.is_finite() && cpu.some.avg60 >= 0.0);
            assert!(cpu.some.avg300.is_finite() && cpu.some.avg300 >= 0.0);
        }
    }
}
