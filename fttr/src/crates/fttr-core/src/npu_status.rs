//! Synchronous NPU status collection, independent of daemon scheduling.
use crate::{command, npu_hooks, npu_ppe as ppe};
use fttr_api::{NpuAdmissionModel, NpuStatus};
use std::{io, path::Path, time::Duration};

fn check_hooks(status: &NpuStatus, model: NpuAdmissionModel) -> io::Result<bool> {
    let routed = status.wan_upstream || status.wan_downstream;
    let bridge = status.onu_bridge;
    let mut all_ready = true;
    if routed {
        match model {
            NpuAdmissionModel::PortMask => {
                if !status.routed_mask_valid {
                    return Err(io::Error::other("routed port mask unavailable"));
                }
            }
            NpuAdmissionModel::DirectionOnly => {
                if !status.direction_mask_valid {
                    return Err(io::Error::other("FTTR direction mask unavailable"));
                }
            }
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
        match model {
            NpuAdmissionModel::PortMask => {
                if !status.mask_valid {
                    return Err(io::Error::other("bridge port mask unavailable"));
                }
            }
            NpuAdmissionModel::DirectionOnly => {
                if !status.direction_mask_valid {
                    return Err(io::Error::other("FTTR direction mask unavailable"));
                }
            }
        }
        let json = command::run_sync(
            "nft",
            &["-j", "list", "flowtable", "bridge", "fw4", "fb"],
            Duration::from_secs(2),
        )?;
        let table: serde_json::Value = serde_json::from_str(&json).map_err(io::Error::other)?;
        let ports = status
            .active_ports
            .iter()
            .map(|p| (p.clone(), Vec::new()))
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

pub fn status_for_model(model: NpuAdmissionModel, onu_port_count: usize) -> NpuStatus {
    let mut status = match model {
        NpuAdmissionModel::PortMask => {
            let mut status = ppe::status_from(
                Path::new("/etc/config/fttr"),
                Path::new("/sys/kernel/debug/ppe"),
                Path::new("/sys/module/h3c_fmcs/parameters"),
            );
            ppe::populate_optional_direction_mask(
                &mut status,
                Path::new("/sys/module/airoha_eth/parameters"),
            );
            status
        }
        NpuAdmissionModel::DirectionOnly => ppe::status_from_direction_only(
            Path::new("/etc/config/fttr"),
            Path::new("/sys/kernel/debug/ppe"),
            Path::new("/sys/module/airoha_eth/parameters"),
            Path::new("/sys/class/net"),
            onu_port_count,
        ),
    };

    match check_hooks(&status, model) {
        Ok(ready) => {
            status.hooks_valid = true;
            status.fw4_hooks_ready = ready;
        }
        Err(error) => status.errors.push(format!("fw4 hooks: {error}")),
    }

    status
}
