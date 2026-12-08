// Copyright 2026 Lazuli Kao / openwrt-fttr contributors
// SPDX-License-Identifier: Apache-2.0

//! Parser for `/sys/kernel/debug/ppe/config` across NPU-attached and CPU-direct PPE kernels.

use fttr_api::NpuEnginePath;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PpeEngineConfig {
    pub attached: bool,
    pub path: Option<NpuEnginePath>,
    pub flow_stats_enabled: Option<bool>,
}

fn parse_bool_kv(raw: &str, key: &str) -> Option<bool> {
    raw.lines().find_map(|line| match line.split_once(':') {
        Some((k, v)) if k.trim() == key => match v.trim() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        },
        _ => None,
    })
}

pub(crate) fn parse_ppe_engine_config(raw: &str) -> Option<PpeEngineConfig> {
    let npu_attached = parse_bool_kv(raw, "npu_attached");
    let ppe_initialized = parse_bool_kv(raw, "ppe_initialized");
    let path = match (npu_attached, ppe_initialized) {
        (Some(true), _) => Some(NpuEnginePath::NpuAttached),
        (_, Some(true)) => Some(NpuEnginePath::CpuDirect),
        (Some(false), _) | (_, Some(false)) => None,
        (None, None) => return None,
    };
    Some(PpeEngineConfig {
        attached: path.is_some(),
        path,
        flow_stats_enabled: parse_bool_kv(raw, "flow_stats_enabled"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_legacy_npu_and_cpu_direct_ppe_paths() {
        assert_eq!(
            parse_ppe_engine_config("npu_attached: 1\n"),
            Some(PpeEngineConfig {
                attached: true,
                path: Some(NpuEnginePath::NpuAttached),
                flow_stats_enabled: None,
            })
        );
        assert_eq!(
            parse_ppe_engine_config("npu_attached: 0\nppe_initialized: 1\nflow_stats_enabled: 0\n"),
            Some(PpeEngineConfig {
                attached: true,
                path: Some(NpuEnginePath::CpuDirect),
                flow_stats_enabled: Some(false),
            })
        );
        assert_eq!(
            parse_ppe_engine_config("npu_attached: 1\nppe_initialized: 1\nflow_stats_enabled: 1\n"),
            Some(PpeEngineConfig {
                attached: true,
                path: Some(NpuEnginePath::NpuAttached),
                flow_stats_enabled: Some(true),
            })
        );
        assert_eq!(
            parse_ppe_engine_config("npu_attached: 0\nppe_initialized: 0\n"),
            Some(PpeEngineConfig {
                attached: false,
                path: None,
                flow_stats_enabled: None,
            })
        );
        assert_eq!(parse_ppe_engine_config("npu_attached: invalid\n"), None);
    }
}
