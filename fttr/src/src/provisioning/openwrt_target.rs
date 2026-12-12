//! The OpenWrt template graph derives deterministic 128-bit IDs from UCI section identity.
use super::{config, model::*};
use crate::domain::WifiSecurity;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, num::NonZeroU16};

pub(super) fn derive_business_id(kind: &str, template: &str, section_id: &str) -> BusinessId {
    let mut hash = Sha256::new();
    hash.update(b"fttr-v0-business-id\0");
    hash.update((kind.len() as u32).to_be_bytes());
    hash.update(kind.as_bytes());
    hash.update((template.len() as u32).to_be_bytes());
    hash.update(template.as_bytes());
    hash.update((section_id.len() as u32).to_be_bytes());
    hash.update(section_id.as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes == [0; 16] {
        bytes[15] = 1;
    }
    BusinessId(bytes)
}

fn values<'a>(row: &'a config::Section, key: &str) -> impl Iterator<Item = &'a str> {
    row.options
        .get(key)
        .into_iter()
        .flatten()
        .map(String::as_str)
}

fn flag(row: &config::Section, name: &str) -> Result<bool, String> {
    match row.get(name) {
        "" | "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(format!("{name} must be 0 or 1")),
    }
}

pub(super) fn compile(
    rows: &[(String, config::Section)],
    template: &str,
) -> Result<OpenwrtTarget, String> {
    let mut graph = OpenwrtTarget {
        wlans: Vec::new(),
        networks: Vec::new(),
    };
    let mut ids = BTreeSet::new();
    let mut wlan_sections = Vec::new();
    let belongs = |row: &config::Section| row.get("template") == template;
    for (section_id, row) in rows
        .iter()
        .filter(|(_, row)| row.kind == "wifi" && belongs(row))
    {
        let id = derive_business_id("wifi", template, section_id);
        if !ids.insert(id) {
            return Err("duplicate derived WLAN ID".into());
        }
        let band = match row.get("radio") {
            "2g" => RadioBand::Ghz2,
            "5g" => RadioBand::Ghz5,
            _ => return Err("unsupported WLAN band".into()),
        };
        let security = match row.get("security") {
            "" => WlanSecurity::Keep,
            "none" => WlanSecurity::Open,
            raw => WlanSecurity::Keyed {
                mode: match raw {
                    "wpa2-psk" => WifiSecurity::Wpa2Psk,
                    "wpa3-sae" => WifiSecurity::Wpa3Sae,
                    "wpa2-psk/wpa3-sae" => WifiSecurity::Wpa2PskWpa3Sae,
                    "wpa-psk/wpa2-psk" => WifiSecurity::WpaPskWpa2Psk,
                    _ => return Err("unsupported WLAN security".into()),
                },
                key: row.get("key").into(),
            },
        };
        wlan_sections.push((section_id.as_str(), id));
        graph.wlans.push(OpenwrtWlan {
            id,
            band,
            security,
            ssid: row.get("ssid").into(),
            enabled: flag(row, "enabled")?,
            broadcast: flag(row, "broadcast")?,
        });
    }
    let mut vids = BTreeSet::new();
    let mut bound_wlans = BTreeSet::new();
    let mut pvids = BTreeSet::new();
    for (label, row) in rows
        .iter()
        .filter(|(_, row)| row.kind == "network" && belongs(row))
    {
        let id = derive_business_id("network", template, label);
        if !ids.insert(id) {
            return Err("duplicate derived network ID".into());
        }
        let vid = NonZeroU16::new(row.number("vlan", 4094)? as u16)
            .ok_or_else(|| format!("{label}: tagged uplink requires a nonzero VLAN"))?;
        if !vids.insert(vid) {
            return Err(format!("{label}: repeated uplink VID"));
        }
        if !matches!(row.get("priority"), "" | "0") {
            return Err(format!("{label}: PCP is not supported by this backend"));
        }
        let mut ports = Vec::new();
        let mut local_ports = BTreeSet::new();
        for (raw, policy) in values(row, "port")
            .map(|v| (v, LanPolicy::UntaggedPvid))
            .chain(values(row, "tagged_port").map(|v| (v, LanPolicy::Tagged)))
        {
            let port = match raw {
                "lan1" => LanPort::Lan1,
                "lan2" => LanPort::Lan2,
                "lan3" => LanPort::Lan3,
                "lan4" => LanPort::Lan4,
                _ => return Err(format!("{label}: unknown logical LAN role")),
            };
            if !local_ports.insert(port)
                || (policy == LanPolicy::UntaggedPvid && !pvids.insert(port))
            {
                return Err(format!("{label}: conflicting LAN member or PVID"));
            }
            ports.push((port, policy));
        }
        let mut wlans = Vec::new();
        for reference in values(row, "ssid") {
            let wlan_id = wlan_sections
                .iter()
                .find(|&&(sec_id, _)| sec_id == reference)
                .map(|&(_, id)| id)
                .ok_or_else(|| format!("{label}: SSID must reference the same template"))?;
            if !bound_wlans.insert(wlan_id) {
                return Err(format!("{label}: WLAN belongs to multiple L2 services"));
            }
            wlans.push(wlan_id);
        }
        ports.sort_by_key(|&(port, _)| port);
        wlans.sort_unstable();
        graph.networks.push(OpenwrtNetwork {
            id,
            vid,
            ports,
            wlans,
            classification: config::normalize_custom_vlan_service_list(
                row.options.get("service_list").map_or(&[], Vec::as_slice),
            )?,
        });
    }
    graph.wlans.sort_by_key(|w| w.id);
    graph.networks.sort_by_key(|n| n.id);
    Ok(graph)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_wlan_may_use_default_network() {
        let mut wifi = config::Section {
            kind: "wifi".into(),
            ..Default::default()
        };
        wifi.options.insert("template".into(), vec!["home".into()]);
        wifi.options.insert("radio".into(), vec!["2g".into()]);
        let rows = vec![("wifi_test".into(), wifi)];
        let target = compile(&rows, "home").ok().unwrap();
        assert!(target.wlans[0].enabled);
        assert!(target.networks.is_empty());
    }
}
