//! Resolve learned source MACs through bridge ports to currently online ONU identities.
//! Read-only sysfs observations; no bridge utility or forwarding changes are required.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

const MAX_FDB_BYTES: u64 = 1024 * 1024;
const USER_HZ: u32 = 100; // Linux bridge sysfs exposes USER_HZ ticks.
const IDENTITY_MAX_AGE_TICKS: u32 = 60 * USER_HZ;

pub(crate) struct LearnedLink {
    pub onu_serial: String,
    pub bridge: String,
    pub age_seconds: Option<f64>,
    pub ageing_seconds: Option<u32>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Read `/sys/class/net/<bridge>/bridge/ageing_time` and convert the kernel
/// clock ticks (USER_HZ) into whole seconds.
pub(crate) fn bridge_ageing_seconds(bridge: &str) -> Option<u32> {
    if !valid_name(bridge) {
        return None;
    }
    let ticks = std::fs::read_to_string(format!("/sys/class/net/{bridge}/bridge/ageing_time"))
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    Some(ageing_seconds_from_ticks(ticks))
}

pub(crate) fn interface_bridge_ageing_seconds(interface: &str) -> Option<u32> {
    if !valid_name(interface) {
        return None;
    }
    let bridge = std::fs::read_link(format!("/sys/class/net/{interface}/master")).ok()?;
    bridge_ageing_seconds(bridge.file_name()?.to_str()?)
}

fn ageing_seconds_from_ticks(ticks: u32) -> u32 {
    ticks / USER_HZ
}

pub(crate) fn discover(
    onus: &BTreeMap<u16, String>,
    interfaces: &BTreeMap<u16, String>,
) -> Result<BTreeMap<String, String>, String> {
    observe(onus, interfaces).map(|links| {
        links
            .into_iter()
            .map(|(mac, link)| (mac, link.onu_serial))
            .collect()
    })
}

pub(crate) fn observe(
    onus: &BTreeMap<u16, String>,
    interfaces: &BTreeMap<u16, String>,
) -> Result<BTreeMap<String, LearnedLink>, String> {
    read_links(onus, interfaces, Some(IDENTITY_MAX_AGE_TICKS))
        .map_err(|e| format!("ONU source-link discovery: {e}"))
}

/// Full bridge FDB observation for topology reporting.
///
/// Unlike [`observe`], this does not impose a shorter freshness window. The
/// kernel bridge already expires learned entries according to `ageing_time`,
/// so every entry still present in `brforward` is a valid observation.
pub(crate) fn observe_fdb(
    onus: &BTreeMap<u16, String>,
    interfaces: &BTreeMap<u16, String>,
) -> Result<BTreeMap<String, LearnedLink>, String> {
    read_links(onus, interfaces, None).map_err(|e| format!("ONU source-link discovery: {e}"))
}

fn read_links(
    onus: &BTreeMap<u16, String>,
    interfaces: &BTreeMap<u16, String>,
    max_age_ticks: Option<u32>,
) -> io::Result<BTreeMap<String, LearnedLink>> {
    let mut bridges: BTreeMap<String, BTreeMap<u16, String>> = BTreeMap::new();
    for (onu, sn) in onus {
        let Some(interface) = interfaces.get(onu) else {
            continue;
        };
        if interface.is_empty()
            || !interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ONU interface",
            ));
        }
        let base = format!("/sys/class/net/{interface}");
        let port = match std::fs::read_to_string(format!("{base}/brport/port_no")) {
            Ok(value) => value,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let port = u16::from_str_radix(port.trim().trim_start_matches("0x"), 16).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid bridge port number")
        })?;
        let bridge = std::fs::read_link(format!("{base}/master"))?;
        let bridge = bridge
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid bridge name"))?;
        let ports = bridges.entry(bridge.into()).or_default();
        if ports.insert(port, sn.clone()).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate ONU bridge port",
            ));
        }
    }
    let mut result = BTreeMap::<String, LearnedLink>::new();
    let mut conflicts = BTreeSet::new();
    for (bridge, ports) in bridges {
        let mut data = Vec::new();
        std::fs::File::open(format!("/sys/class/net/{bridge}/brforward"))?
            .take(MAX_FDB_BYTES + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FDB_BYTES || data.len() % 16 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or oversized bridge FDB",
            ));
        }
        let ageing_seconds = bridge_ageing_seconds(&bridge);
        for (mac, (onu_serial, age)) in resolve_fdb(&data, &ports, max_age_ticks) {
            if result
                .get(&mac)
                .is_some_and(|old| old.onu_serial != onu_serial)
            {
                conflicts.insert(mac.clone());
            }
            result.insert(
                mac,
                LearnedLink {
                    onu_serial,
                    bridge: bridge.clone(),
                    age_seconds: age.map(|ticks| f64::from(ticks) / f64::from(USER_HZ)),
                    ageing_seconds,
                },
            );
        }
    }
    result.retain(|mac, _| !conflicts.contains(mac));
    Ok(result)
}

fn resolve_fdb(
    data: &[u8],
    ports: &BTreeMap<u16, String>,
    max_age_ticks: Option<u32>,
) -> BTreeMap<String, (String, Option<u32>)> {
    let mut learned: BTreeMap<String, BTreeMap<u16, Option<u32>>> = BTreeMap::new();
    for entry in data.chunks_exact(16) {
        let age = u32::from_ne_bytes(entry[8..12].try_into().unwrap());
        if entry[7] != 0 || entry[0] & 1 != 0 || max_age_ticks.is_some_and(|limit| age > limit) {
            // Local and multicast entries never identify a learned host. The
            // optional freshness cutoff is only used for MQTT sender identity.
            continue;
        }
        let mac = entry[..6]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>();
        let port = u16::from(entry[6]) | (u16::from(entry[12]) << 8);
        // brforward also encodes static entries with zero ticks. Do not report
        // that value as a measured age. For duplicates on a port, keep the
        // most recent timed learning observation (the sysfs view has no VID).
        let youngest = learned.entry(mac).or_default().entry(port).or_default();
        if age != 0 && youngest.is_none_or(|previous| age < previous) {
            *youngest = Some(age);
        }
    }
    learned
        .into_iter()
        .filter_map(|(mac, seen)| {
            if seen.len() != 1 {
                return None;
            }
            let (port, age) = seen.into_iter().next()?;
            ports.get(&port).cloned().map(|sn| (mac, (sn, age)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(port: u16, local: bool, age: u32) -> [u8; 16] {
        let mut e = [0; 16];
        e[..6].copy_from_slice(&[2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        e[6] = port as u8;
        e[7] = u8::from(local);
        e[8..12].copy_from_slice(&age.to_ne_bytes());
        e[12] = (port >> 8) as u8;
        e
    }

    #[test]
    fn resolves_dynamic_mac_to_exact_online_onu_including_high_port_byte() {
        let ports = BTreeMap::from([(275, "H3CT12345678".into())]);
        assert_eq!(
            resolve_fdb(
                &entry(275, false, 100),
                &ports,
                Some(IDENTITY_MAX_AGE_TICKS)
            )["02AABBCCDDEE"],
            ("H3CT12345678".into(), Some(100))
        );
        for e in [
            entry(275, true, 0),
            entry(275, false, IDENTITY_MAX_AGE_TICKS + 1),
            entry(18, false, 0),
        ] {
            assert!(resolve_fdb(&e, &ports, Some(IDENTITY_MAX_AGE_TICKS)).is_empty());
        }
    }

    #[test]
    fn topology_observation_keeps_entries_up_to_kernel_ageing() {
        let ports = BTreeMap::from([(19, "H3CT12345678".into())]);
        let age = 300 * USER_HZ;
        assert_eq!(
            resolve_fdb(&entry(19, false, age), &ports, None)["02AABBCCDDEE"],
            ("H3CT12345678".into(), Some(age))
        );
        let mut multicast = entry(19, false, 0);
        multicast[0] |= 1;
        for e in [entry(19, true, 0), multicast, entry(8, false, 0)] {
            assert!(resolve_fdb(&e, &ports, None).is_empty());
        }
    }

    #[test]
    fn ageing_ticks_convert_to_user_hz_seconds() {
        assert_eq!(ageing_seconds_from_ticks(300 * USER_HZ), 300);
        assert_eq!(ageing_seconds_from_ticks(0), 0);
    }

    #[test]
    fn only_nonzero_fdb_ages_can_establish_learning_time() {
        let ports = BTreeMap::from([(19, "H3CT12345678".into())]);
        assert_eq!(
            resolve_fdb(&entry(19, false, 0), &ports, None)["02AABBCCDDEE"].1,
            None
        );
        let data = [
            entry(19, false, 180),
            entry(19, false, 75),
            entry(19, false, 0),
        ]
        .concat();
        assert_eq!(resolve_fdb(&data, &ports, None)["02AABBCCDDEE"].1, Some(75));
    }

    #[test]
    fn conflicting_port_including_non_onu_port_is_not_an_identity() {
        let ports = BTreeMap::from([(19, "H3CT12345678".into())]);
        let data = [entry(19, false, 0), entry(8, false, 0)].concat();
        assert!(resolve_fdb(&data, &ports, None).is_empty());
    }
}
