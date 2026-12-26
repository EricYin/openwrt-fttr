//! Synchronous NPU status collection, independent of daemon scheduling.
use crate::{command, npu_hooks, npu_ppe as ppe};
use fttr_api::NpuStatus;
use std::{io, path::Path, time::Duration};

fn check_hooks(status: &NpuStatus, onu_port_count: usize) -> io::Result<bool> {
    let routed = status.wan_upstream || status.wan_downstream;
    let bridge = status.onu_bridge;
    let mut all_ready = true;
    if routed {
        if !status.direction_mask_valid {
            return Err(io::Error::other("FTTR direction mask unavailable"));
        }
        let json = command::run_sync(
            "nft",
            &["-j", "list", "flowtable", "inet", "fw4", "ft"],
            Duration::from_secs(2),
        )?;
        let table: serde_json::Value = serde_json::from_str(&json).map_err(io::Error::other)?;
        let has_flags = table["nftables"].as_array().is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| entry["flowtable"].get("flags").is_some())
        });
        let text = if has_flags {
            String::new()
        } else {
            command::run_sync(
                "nft",
                &["list", "flowtable", "inet", "fw4", "ft"],
                Duration::from_secs(2),
            )?
        };
        if !npu_hooks::routed_hooks_ready(&table, &text) {
            all_ready = false;
        }
    }
    if bridge {
        if !status.direction_mask_valid {
            return Err(io::Error::other("FTTR direction mask unavailable"));
        }
        let json = command::run_sync(
            "nft",
            &["-j", "list", "flowtable", "bridge", "fw4", "fb"],
            Duration::from_secs(2),
        )?;
        let table: serde_json::Value = serde_json::from_str(&json).map_err(io::Error::other)?;
        let live_ports = if status.active_ports.is_empty() && status.config_valid {
            ppe::discover_live_bridge_ports(
                Path::new("/sys/class/net"),
                &status.bridge,
                onu_port_count,
            )
        } else {
            status.active_ports.clone()
        };
        let ports = live_ports
            .into_iter()
            .map(|p| (p, Vec::new()))
            .collect::<Vec<_>>();
        let has_flags = table["nftables"].as_array().is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| entry["flowtable"].get("flags").is_some())
        });
        let text = if has_flags {
            String::new()
        } else {
            command::run_sync(
                "nft",
                &["list", "flowtable", "bridge", "fw4", "fb"],
                Duration::from_secs(2),
            )?
        };
        if !npu_hooks::hooks_ready(&table, &ports, &text) {
            all_ready = false;
        }
    }
    Ok(all_ready)
}

pub fn status(onu_port_count: usize) -> NpuStatus {
    let mut status = ppe::status_from_direction_only(
        Path::new("/etc/config/fttr"),
        Path::new("/sys/kernel/debug/ppe"),
        Path::new("/sys/module/airoha_eth/parameters"),
        Path::new("/sys/class/net"),
        onu_port_count,
    );

    match check_hooks(&status, onu_port_count) {
        Ok(ready) => {
            status.hooks_valid = true;
            status.fw4_hooks_ready = ready;
        }
        Err(error) => status.errors.push(format!("fw4 hooks: {error}")),
    }

    status
}
