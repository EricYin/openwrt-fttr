//! Airoha PPE observations shared across HM2004-DU (PortMask) and AN4475-G2 (DirectionOnly).
use crate::model::{NpuStatus, PpeFlowEntry};
use fttr_api::NpuAdmissionModel;
use std::{fs, path::Path};

/// Parse single line from `/sys/kernel/debug/ppe/bind` or `/sys/kernel/debug/ppe/entries`.
pub fn parse_ppe_entry(line: &str) -> Option<PpeFlowEntry> {
    let mut parts = line.split_whitespace();
    let index = parts.next()?.to_string();
    let state = parts.next()?.to_string();
    if index.len() > 8
        || !index.bytes().all(|b| b.is_ascii_hexdigit())
        || !matches!(state.as_str(), "BND" | "UNB" | "FIN" | "INV")
    {
        return None;
    }
    let mut type_parts = Vec::new();
    let mut next_token = parts.next();
    while let Some(tok) = next_token {
        if tok.contains('=') {
            break;
        }
        type_parts.push(tok);
        next_token = parts.next();
    }
    let pkt_type = type_parts.join(" ");
    if pkt_type.is_empty() {
        return None;
    }
    let mut orig_tuple = String::new();
    let mut new_tuple = String::new();
    let mut eth = String::new();
    let mut vlan = String::new();
    let mut packets = None;
    let mut bytes = None;

    let mut current_token = next_token;
    while let Some(tok) = current_token {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "orig" => orig_tuple = v.to_string(),
                "new" => new_tuple = v.to_string(),
                "eth" => eth = v.to_string(),
                "vlan" => vlan = v.to_string(),
                "packets" => packets = v.parse::<u64>().ok(),
                "bytes" => bytes = v.parse::<u64>().ok(),
                _ => {}
            }
        }
        current_token = parts.next();
    }

    let counters_valid = packets.is_some() && bytes.is_some() && pkt_type != "L2B";
    Some(PpeFlowEntry {
        index,
        state,
        pkt_type,
        orig_tuple,
        new_tuple,
        eth,
        vlan,
        packets: packets.unwrap_or(0),
        bytes: bytes.unwrap_or(0),
        counters_valid,
        packets_exact: packets.map(|v| v.to_string()).unwrap_or_default(),
        bytes_exact: bytes.map(|v| v.to_string()).unwrap_or_default(),
    })
}

fn new_status(model: NpuAdmissionModel) -> NpuStatus {
    use fttr_api::uci_defaults::offload;
    NpuStatus {
        supported: true,
        admission_model: Some(model),
        sampled_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        bridge: offload::BRIDGE.into(),
        bridge_offload_enabled: offload::ENABLED,
        wan_upstream: offload::WAN_UPSTREAM,
        wan_downstream: offload::WAN_DOWNSTREAM,
        onu_bridge: offload::ONU_BRIDGE,
        ..Default::default()
    }
}

fn populate_uci_config(status: &mut NpuStatus, config_path: &Path) {
    if let Ok(config) = crate::config::committed(config_path) {
        status.config_valid = true;
        for (option, flag) in [
            ("wan_upstream", &mut status.wan_upstream),
            ("wan_downstream", &mut status.wan_downstream),
            ("onu_bridge", &mut status.onu_bridge),
        ] {
            if let Some(value) = config.option("offload", option) {
                *flag = value == "1";
                if value != "0" && value != "1" {
                    status.config_valid = false;
                    status
                        .errors
                        .push(format!("offload.{option}: expected 0 or 1"));
                }
            }
        }
        if let Some(val) = config.option("offload", "enabled") {
            status.bridge_offload_enabled = val == "1";
            if val != "0" && val != "1" {
                status.config_valid = false;
                status
                    .errors
                    .push("offload.enabled: expected 0 or 1".into());
            }
        }
        if let Some(b) = config.option("offload", "bridge") {
            if b.is_empty()
                || b.len() > 15
                || !b
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"_.-".contains(&v))
            {
                status.config_valid = false;
                status
                    .errors
                    .push("offload.bridge: invalid interface name".into());
            }
            status.bridge = b;
        }
    } else {
        status.errors.push("FTTR configuration: read failed".into());
    }
}

fn populate_ppe_config(status: &mut NpuStatus, ppe_debug_path: &Path) -> Option<bool> {
    let mut flow_stats_enabled = None;
    if let Ok(ppe_cfg) = fs::read_to_string(ppe_debug_path.join("config")) {
        if let Some(engine) =
            crate::platform::openwrt::ppe_config::parse_ppe_engine_config(&ppe_cfg)
        {
            status.engine_valid = true;
            status.engine_attached = engine.attached;
            status.engine_path = engine.path;
            flow_stats_enabled = engine.flow_stats_enabled;
        }
    }
    if !status.engine_valid {
        status
            .errors
            .push("PPE config: missing or invalid ppe_initialized/npu_attached".into());
    }
    flow_stats_enabled
}

fn populate_ppe_flows(
    status: &mut NpuStatus,
    ppe_debug_path: &Path,
    flow_stats_enabled: Option<bool>,
) {
    let counters_disabled = flow_stats_enabled == Some(false);
    let legacy_direction_only = flow_stats_enabled.is_none()
        && status.admission_model == Some(NpuAdmissionModel::DirectionOnly);
    if let Ok(bind_content) = fs::read_to_string(ppe_debug_path.join("bind")) {
        status.flows_valid = true;
        status.counters_valid = !counters_disabled;
        for line in bind_content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(mut entry) = parse_ppe_entry(line) {
                if entry.state != "BND" {
                    status.flows_valid = false;
                    continue;
                }
                // Older DirectionOnly kernels print zero placeholders without a capability bit.
                entry.counters_valid &= !(counters_disabled
                    || (legacy_direction_only && entry.packets == 0 && entry.bytes == 0));
                status.counters_valid &= entry.counters_valid;
                match (
                    status.total_packets.checked_add(entry.packets),
                    status.total_bytes.checked_add(entry.bytes),
                ) {
                    (Some(packets), Some(bytes)) => {
                        status.total_packets = packets;
                        status.total_bytes = bytes;
                    }
                    _ => status.counters_valid = false,
                }
                status.bound_flows.push(entry);
            } else {
                status.flows_valid = false;
            }
        }
    }
    status.counters_valid &= status.flows_valid && status.engine_valid && status.engine_attached;
    if !status.flows_valid {
        status.errors.push("PPE bind: read or parse failed".into());
    }
    if !status.counters_valid {
        status.errors.push(if counters_disabled {
            "PPE counters: disabled in kernel".into()
        } else {
            "PPE counters: unavailable, invalid or overflowing".into()
        });
    }
    status.total_packets_exact = status.total_packets.to_string();
    status.total_bytes_exact = status.total_bytes.to_string();
    status.bound_entries = status.bound_flows.len() as u32;
    for flow in &status.bound_flows {
        if flow.pkt_type.starts_with("IPv4") {
            status.bound_ipv4_entries += 1;
        } else if flow.pkt_type.starts_with("IPv6") {
            status.bound_ipv6_entries += 1;
        }
    }

    if let Ok(entries_content) = fs::read_to_string(ppe_debug_path.join("entries")) {
        status.entries_valid = true;
        for line in entries_content.lines().filter(|l| !l.trim().is_empty()) {
            if parse_ppe_entry(line).is_some() {
                status.total_entries += 1;
            } else {
                status.entries_valid = false;
            }
        }
    }
    if !status.entries_valid {
        status
            .errors
            .push("PPE entries: read or parse failed".into());
    }
}

fn read_text(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok().map(|v| v.trim().to_owned())
}

fn discover_live_bridge_ports(net_path: &Path, bridge: &str) -> Vec<String> {
    if read_text(net_path.join("fttr0/carrier")).as_deref() != Some("1")
        || read_text(net_path.join(bridge).join("bridge/vlan_filtering")).as_deref() != Some("0")
    {
        return Vec::new();
    }
    let expected_master = format!("../{bridge}");
    let mut ports = Vec::new();
    #[cfg(feature = "platform-fiberhome-an4475-g2")]
    let count = crate::platform::fiberhome_an4475_g2::active_resources()
        .onu_ids
        .len();
    #[cfg(not(feature = "platform-fiberhome-an4475-g2"))]
    let count = 128;
    for port in 1..=count {
        let name = format!("fttr{port}");
        let path = net_path.join(&name);
        if read_text(path.join("carrier")).as_deref() != Some("1")
            || read_text(path.join("brport/state")).as_deref() != Some("3")
            || fs::read_link(path.join("master")).ok().as_deref()
                != Some(Path::new(&expected_master))
        {
            continue;
        }
        ports.push(name);
    }
    ports
}

/// Collect hardware NPU and offload status for `PortMask` platforms (H3C HM2004-DU).
pub fn status_from(
    config_path: &Path,
    ppe_debug_path: &Path,
    module_params_path: &Path,
) -> NpuStatus {
    let mut status = new_status(NpuAdmissionModel::PortMask);

    populate_uci_config(&mut status, config_path);
    let flow_stats_enabled = populate_ppe_config(&mut status, ppe_debug_path);

    if let Ok(val) = fs::read_to_string(module_params_path.join("bridge_offload_mask")) {
        if let Ok(mask) = val.trim().parse::<u16>() {
            status.bridge_offload_mask = mask;
            status.mask_valid = true;
        }
    }
    if !status.mask_valid {
        status
            .errors
            .push("bridge_offload_mask: read or parse failed".into());
    }

    if let Ok(val) = fs::read_to_string(module_params_path.join("routed_offload_mask")) {
        if let Ok(mask) = val.trim().parse::<u16>() {
            status.routed_offload_mask = mask;
            status.routed_mask_valid = true;
        }
    }
    if !status.routed_mask_valid {
        status
            .errors
            .push("routed_offload_mask: read or parse failed".into());
    }
    let mut mask = 0;
    if (status.wan_upstream || status.wan_downstream) && status.routed_mask_valid {
        mask |= status.routed_offload_mask;
    }
    if status.onu_bridge && status.mask_valid {
        mask |= status.bridge_offload_mask;
    }
    for i in 0..16 {
        if mask & (1 << i) != 0 {
            status.active_ports.push(format!("fttr{}", i + 1));
        }
    }

    if let Ok(val) = fs::read_to_string(module_params_path.join("bridge_offload_debug")) {
        status.bridge_offload_debug = val.trim().eq_ignore_ascii_case("y") || val.trim() == "1";
        status.debug_valid = matches!(val.trim(), "Y" | "y" | "N" | "n" | "0" | "1");
    }
    if !status.debug_valid {
        status
            .errors
            .push("bridge_offload_debug: read or parse failed".into());
    }

    populate_ppe_flows(&mut status, ppe_debug_path, flow_stats_enabled);
    status
}

/// Collect hardware NPU and offload status for `DirectionOnly` platforms (FiberHome AN4475-G2).
pub fn status_from_direction_only(
    config_path: &Path,
    ppe_debug_path: &Path,
    airoha_params_path: &Path,
    net_path: &Path,
) -> NpuStatus {
    let mut status = new_status(NpuAdmissionModel::DirectionOnly);

    populate_uci_config(&mut status, config_path);
    let flow_stats_enabled = populate_ppe_config(&mut status, ppe_debug_path);

    if let Ok(val) = fs::read_to_string(airoha_params_path.join("fttr_offload_directions")) {
        if let Ok(mask) = val.trim().parse::<u8>() {
            if mask <= 7 {
                status.direction_mask = mask;
                status.direction_mask_valid = true;
            }
        }
    }
    if !status.direction_mask_valid {
        status
            .errors
            .push("fttr_offload_directions: read or parse failed".into());
    }

    if let Ok(val) = fs::read_to_string(airoha_params_path.join("ppe_debug")) {
        status.bridge_offload_debug = val.trim().eq_ignore_ascii_case("y") || val.trim() == "1";
        status.debug_valid = matches!(val.trim(), "Y" | "y" | "N" | "n" | "0" | "1");
    }
    if !status.debug_valid {
        status.errors.push("ppe_debug: read or parse failed".into());
    }

    if status.direction_mask_valid && status.direction_mask != 0 && status.config_valid {
        let ports = discover_live_bridge_ports(net_path, &status.bridge);
        let min_ports = if status.direction_mask & 3 != 0 { 1 } else { 2 };
        if ports.len() >= min_ports {
            status.active_ports = ports;
        }
    }

    populate_ppe_flows(&mut status, ppe_debug_path, flow_stats_enabled);
    status
}

pub(crate) fn populate_optional_direction_mask(status: &mut NpuStatus, airoha_params_path: &Path) {
    if let Ok(val) = fs::read_to_string(airoha_params_path.join("fttr_offload_directions")) {
        if let Ok(mask) = val.trim().parse::<u8>() {
            if mask <= 7 {
                status.direction_mask = mask;
                status.direction_mask_valid = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ppe_entry_handles_5t_and_l2b() {
        let line_5t = "003b0 BND IPv4 5T orig=192.0.2.1:5001->192.0.2.2:5001 new=192.0.2.1:5001->192.0.2.2:5001 eth=02:00:00:00:00:01->02:00:00:00:00:02 etype=0800 data=00000000 vlan=259,0 ib1=100001ab ib2=00000000 packets=18239 bytes=27358500";
        let entry = parse_ppe_entry(line_5t).unwrap();
        assert_eq!(entry.index, "003b0");
        assert_eq!(entry.state, "BND");
        assert_eq!(entry.pkt_type, "IPv4 5T");
        assert_eq!(entry.orig_tuple, "192.0.2.1:5001->192.0.2.2:5001");
        assert_eq!(entry.eth, "02:00:00:00:00:01->02:00:00:00:00:02");
        assert_eq!(entry.vlan, "259,0");
        assert_eq!(entry.packets, 18239);
        assert_eq!(entry.bytes, 27358500);

        let line_l2b = "008ec UNB     L2B eth=02:00:00:00:00:01->ff:ff:ff:ff:ff:ff etype=0000 data=00000000 vlan=0,0 ib1=540001ac ib2=00000000 packets=0 bytes=0";
        let entry_l2b = parse_ppe_entry(line_l2b).unwrap();
        assert_eq!(entry_l2b.index, "008ec");
        assert_eq!(entry_l2b.state, "UNB");
        assert_eq!(entry_l2b.pkt_type, "L2B");
        assert_eq!(entry_l2b.packets, 0);
    }

    #[test]
    fn populate_ppe_config_supports_legacy_npu_and_cpu_direct() {
        let dir = std::env::temp_dir().join(format!("fttr-ppe-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("config"), "npu_attached: 1\n").unwrap();
        let mut legacy = new_status(NpuAdmissionModel::PortMask);
        assert_eq!(populate_ppe_config(&mut legacy, &dir), None);
        assert!(legacy.engine_valid && legacy.engine_attached);
        assert_eq!(
            legacy.engine_path,
            Some(fttr_api::NpuEnginePath::NpuAttached)
        );

        fs::write(
            dir.join("config"),
            "npu_attached: 0\nppe_initialized: 1\nflow_stats_enabled: 0\n",
        )
        .unwrap();
        let mut cpu_direct = new_status(NpuAdmissionModel::DirectionOnly);
        assert_eq!(populate_ppe_config(&mut cpu_direct, &dir), Some(false));
        assert!(cpu_direct.engine_valid && cpu_direct.engine_attached);
        assert_eq!(
            cpu_direct.engine_path,
            Some(fttr_api::NpuEnginePath::CpuDirect)
        );

        fs::write(dir.join("config"), "npu_attached: 0\nppe_initialized: 0\n").unwrap();
        let mut detached = new_status(NpuAdmissionModel::DirectionOnly);
        assert_eq!(populate_ppe_config(&mut detached, &dir), None);
        assert!(detached.engine_valid && !detached.engine_attached);
        assert_eq!(detached.engine_path, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_and_placeholder_counters_are_not_measured_zeroes() {
        assert!(parse_ppe_entry("index state packets bytes").is_none());
        let missing = parse_ppe_entry("00001 BND IPv4 5T orig=a->b").unwrap();
        assert!(!missing.counters_valid);
        let invalid = parse_ppe_entry("00001 BND IPv4 5T packets=oops bytes=1").unwrap();
        assert!(!invalid.counters_valid);
        let l2 = parse_ppe_entry("00001 BND L2B eth=a->b packets=0 bytes=0").unwrap();
        assert!(!l2.counters_valid);
        let large = parse_ppe_entry(
            "00001 BND IPv4 5T packets=9007199254740993 bytes=18446744073709551615",
        )
        .unwrap();
        assert!(large.counters_valid);
        assert_eq!(large.packets_exact, "9007199254740993");
        assert_eq!(large.bytes_exact, "18446744073709551615");
        let absent = Path::new("/nonexistent-fttr-npu-status-test");
        let status = status_from(absent, absent, absent);
        assert!(!status.config_valid && !status.engine_valid && !status.mask_valid);
        assert!(!status.flows_valid && !status.entries_valid && !status.counters_valid);
        assert!(!status.hooks_valid && !status.fw4_hooks_ready);
        assert!(!status.errors.is_empty());
    }

    #[test]
    fn status_from_aggregates_ppe_and_config() {
        let dir = std::env::temp_dir().join(format!("fttr-npu-status-{}", std::process::id()));
        let cfg_path = dir.join("fttr");
        let ppe_dir = dir.join("ppe");
        let mod_dir = dir.join("params");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&ppe_dir).unwrap();
        fs::create_dir_all(&mod_dir).unwrap();

        fs::write(
            &cfg_path,
            "config offload 'offload'\n option enabled '1'\n option bridge 'br-lan'\n",
        )
        .unwrap();
        fs::write(ppe_dir.join("config"), "npu_attached: 1\n").unwrap();
        fs::write(
            ppe_dir.join("entries"),
            "00001 UNB L2B eth=a->b\n00002 BND IPv4 5T orig=a->b\n00003 FIN IPv4 5T orig=b->a\n",
        )
        .unwrap();
        fs::write(
            ppe_dir.join("bind"),
            "003b0 BND IPv4 5T orig=192.168.1.1:1->192.168.1.2:2 packets=10 bytes=1000\n003b1 BND IPv4 5T orig=192.168.1.2:2->192.168.1.1:1 packets=20 bytes=2000\n",
        )
        .unwrap();
        fs::write(mod_dir.join("bridge_offload_mask"), "14\n").unwrap();
        fs::write(mod_dir.join("routed_offload_mask"), "0\n").unwrap();
        fs::write(mod_dir.join("bridge_offload_debug"), "Y\n").unwrap();

        let s = status_from(&cfg_path, &ppe_dir, &mod_dir);
        assert!(s.supported);
        assert_eq!(s.admission_model, Some(NpuAdmissionModel::PortMask));
        assert!(s.engine_attached);
        assert_eq!(s.engine_path, Some(fttr_api::NpuEnginePath::NpuAttached));
        assert!(s.bridge_offload_enabled);
        assert_eq!(s.bridge_offload_mask, 14);
        assert_eq!(s.active_ports, vec!["fttr2", "fttr3", "fttr4"]);
        assert!(s.bridge_offload_debug);
        assert_eq!(s.total_entries, 3);
        assert_eq!(s.bound_entries, 2);
        assert_eq!(s.total_packets, 30);
        assert_eq!(s.total_bytes, 3000);
        assert!(
            s.config_valid
                && s.engine_valid
                && s.mask_valid
                && s.flows_valid
                && s.entries_valid
                && s.counters_valid
        );

        fs::write(
            &cfg_path,
            "config offload 'offload'\n\toption enabled '0'\n\toption bridge 'br-fttr'\n\toption wan_upstream '1'\n\toption wan_downstream '1'\n\toption onu_bridge '0'\n",
        )
        .unwrap();
        fs::write(mod_dir.join("routed_offload_mask"), "9\n").unwrap();
        let s2 = status_from(&cfg_path, &ppe_dir, &mod_dir);
        assert!(!s2.bridge_offload_enabled);
        assert_eq!(s2.bridge, "br-fttr");
        assert!(s2.wan_upstream && s2.wan_downstream && !s2.onu_bridge);
        assert_eq!(s2.active_ports, vec!["fttr1", "fttr4"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_from_direction_only_reports_truthful_an4475_state() {
        let dir = std::env::temp_dir().join(format!("fttr-npu-dir-only-{}", std::process::id()));
        let cfg_path = dir.join("fttr");
        let ppe_dir = dir.join("ppe");
        let airoha_dir = dir.join("airoha");
        let net_dir = dir.join("net");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&ppe_dir).unwrap();
        fs::create_dir_all(&airoha_dir).unwrap();

        fs::write(
            &cfg_path,
            "config offload 'offload'\n\toption enabled '1'\n\toption bridge 'br-lan'\n\toption wan_upstream '1'\n\toption wan_downstream '1'\n\toption onu_bridge '0'\n",
        )
        .unwrap();
        fs::write(ppe_dir.join("config"), "npu_attached: 1\n").unwrap();
        fs::write(ppe_dir.join("entries"), "").unwrap();
        fs::write(ppe_dir.join("bind"), "").unwrap();
        fs::write(airoha_dir.join("fttr_offload_directions"), "3\n").unwrap();
        fs::write(airoha_dir.join("ppe_debug"), "N\n").unwrap();

        for (rel, val) in [
            ("fttr0/carrier", "1"),
            ("br-lan/bridge/vlan_filtering", "0"),
            ("fttr1/carrier", "1"),
            ("fttr1/brport/state", "3"),
            ("fttr2/carrier", "1"),
            ("fttr2/brport/state", "3"),
        ] {
            let p = net_dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, val).unwrap();
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("../br-lan", net_dir.join("fttr1/master")).unwrap();
            std::os::unix::fs::symlink("../br-lan", net_dir.join("fttr2/master")).unwrap();
        }

        let s = status_from_direction_only(&cfg_path, &ppe_dir, &airoha_dir, &net_dir);
        assert!(s.supported);
        assert_eq!(s.admission_model, Some(NpuAdmissionModel::DirectionOnly));
        assert!(s.engine_valid && s.engine_attached);
        assert_eq!(s.engine_path, Some(fttr_api::NpuEnginePath::NpuAttached));
        assert!(s.direction_mask_valid);
        assert_eq!(s.direction_mask, 3);
        assert!(!s.mask_valid && !s.routed_mask_valid);
        assert_eq!(s.bridge_offload_mask, 0);
        assert_eq!(s.routed_offload_mask, 0);
        assert!(s.debug_valid && !s.bridge_offload_debug);
        assert!(s.errors.is_empty(), "unexpected errors: {:?}", s.errors);
        #[cfg(unix)]
        assert_eq!(s.active_ports, vec!["fttr1", "fttr2"]);

        fs::write(
            ppe_dir.join("bind"),
            "003b0 BND IPv4 5T orig=192.0.2.1:1->192.0.2.2:2 packets=0 bytes=0\n",
        )
        .unwrap();
        for (config, valid, expected_path) in [
            (
                "npu_attached: 1\n",
                false,
                Some(fttr_api::NpuEnginePath::NpuAttached),
            ),
            (
                "npu_attached: 1\nflow_stats_enabled: 0\n",
                false,
                Some(fttr_api::NpuEnginePath::NpuAttached),
            ),
            (
                "npu_attached: 1\nflow_stats_enabled: 1\n",
                true,
                Some(fttr_api::NpuEnginePath::NpuAttached),
            ),
            (
                "npu_attached: 0\nppe_initialized: 1\nflow_stats_enabled: 0\n",
                false,
                Some(fttr_api::NpuEnginePath::CpuDirect),
            ),
        ] {
            fs::write(ppe_dir.join("config"), config).unwrap();
            let s = status_from_direction_only(&cfg_path, &ppe_dir, &airoha_dir, &net_dir);
            assert!(s.engine_valid && s.engine_attached);
            assert_eq!(s.engine_path, expected_path);
            assert!(s.flows_valid);
            assert_eq!(s.bound_entries, 1);
            assert_eq!(s.bound_flows[0].counters_valid, valid);
            assert_eq!(s.counters_valid, valid);
        }

        fs::write(
            ppe_dir.join("config"),
            "npu_attached: 0\nppe_initialized: 0\n",
        )
        .unwrap();
        let detached = status_from_direction_only(&cfg_path, &ppe_dir, &airoha_dir, &net_dir);
        assert!(detached.engine_valid);
        assert!(!detached.engine_attached);
        assert_eq!(detached.engine_path, None);

        fs::write(airoha_dir.join("fttr_offload_directions"), "9\n").unwrap();
        let bad = status_from_direction_only(&cfg_path, &ppe_dir, &airoha_dir, &net_dir);
        assert!(!bad.direction_mask_valid);
        assert!(bad
            .errors
            .iter()
            .any(|e| e.contains("fttr_offload_directions")));
        let _ = fs::remove_dir_all(&dir);
    }
}
