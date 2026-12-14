// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live Neural Processing Unit (NPU) utilization, memory, and frequency telemetry.

use serde::Serialize;

/// Live metrics for one Neural Processing Unit (NPU) accelerator.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct NpuLiveSnapshot {
    /// Human-readable accelerator name or device identifier.
    pub name: String,
    /// OS device identifier (for example `"accel0"` on Linux or `"ane0"` on macOS), if applicable.
    pub device_id: Option<String>,
    /// `true` when the accelerator is runtime-suspended and was intentionally not woken.
    pub suspended: bool,
    /// Core NPU utilization percentage (`0..=100`), when computed from a counter delta.
    pub util_pct: Option<u32>,
    /// Used NPU memory in bytes, when exposed by the driver.
    pub mem_used_bytes: Option<u64>,
    /// Current operating frequency in MHz, when exposed by the driver.
    pub freq_mhz: Option<u64>,
}

/// Stateful NPU live-telemetry collector carrying counter baselines across ticks.
pub(crate) struct NpuCollector {
    prev: Option<crate::npu_usage::NpuUsageSample>,
}

impl NpuCollector {
    pub(crate) fn new() -> Self {
        Self { prev: None }
    }

    pub(crate) fn sample(&mut self) -> Vec<NpuLiveSnapshot> {
        let Some(curr) = crate::npu_usage::sample_npu_usage() else {
            self.prev = None;
            return Vec::new();
        };
        let entries = if let Some(ref prev) = self.prev {
            crate::npu_usage::compute_npu_usage(prev, &curr)
        } else {
            crate::npu_usage::baseline_entries(&curr)
        };
        self.prev = Some(curr);
        entries
            .into_iter()
            .map(|e| NpuLiveSnapshot {
                name: e
                    .name
                    .or_else(|| e.device_id.clone())
                    .unwrap_or_else(|| "NPU".to_string()),
                device_id: e.device_id,
                suspended: e.suspended,
                util_pct: e.util_pct.filter(|&u| u <= 100),
                mem_used_bytes: e.mem_used_bytes,
                freq_mhz: e.freq_mhz,
            })
            .collect()
    }
}
