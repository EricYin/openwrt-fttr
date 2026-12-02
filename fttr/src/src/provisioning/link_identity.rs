//! Resolve learned source MACs through bridge ports to currently online ONU identities.
//! Read-only sysfs observations; no bridge utility or forwarding changes are required.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

const MAX_FDB_BYTES: u64 = 1024 * 1024;
const USER_HZ: u32 = 100; // Linux bridge sysfs exposes USER_HZ ticks.
const MAX_AGE_TICKS: u32 = 60 * USER_HZ;

pub(crate) struct LearnedLink {
    pub onu_serial: String,
    pub bridge: String,
    pub age_seconds: Option<f64>,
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
    read_links(onus, interfaces).map_err(|e| format!("ONU source-link discovery: {e}"))
}

fn read_links(
    onus: &BTreeMap<u16, String>,
    interfaces: &BTreeMap<u16, String>,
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
        for (mac, (onu_serial, age)) in resolve_fdb(&data, &ports) {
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
) -> BTreeMap<String, (String, Option<u32>)> {
    let mut learned: BTreeMap<String, BTreeMap<u16, Option<u32>>> = BTreeMap::new();
    for entry in data.chunks_exact(16) {
        let age = u32::from_ne_bytes(entry[8..12].try_into().unwrap());
        if entry[7] != 0 || entry[0] & 1 != 0 || age > MAX_AGE_TICKS {
            continue; // Local, multicast and stale entries cannot identify MQTT senders.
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
            resolve_fdb(&entry(275, false, 100), &ports)["02AABBCCDDEE"],
            ("H3CT12345678".into(), Some(100))
        );
        for e in [
            entry(275, true, 0),
            entry(275, false, MAX_AGE_TICKS + 1),
            entry(18, false, 0),
        ] {
            assert!(resolve_fdb(&e, &ports).is_empty());
        }
    }

    #[test]
    fn only_nonzero_fdb_ages_can_establish_learning_time() {
        let ports = BTreeMap::from([(19, "H3CT12345678".into())]);
        assert_eq!(
            resolve_fdb(&entry(19, false, 0), &ports)["02AABBCCDDEE"].1,
            None
        );
        let data = [
            entry(19, false, 180),
            entry(19, false, 75),
            entry(19, false, 0),
        ]
        .concat();
        assert_eq!(resolve_fdb(&data, &ports)["02AABBCCDDEE"].1, Some(75));
    }

    #[test]
    fn conflicting_port_including_non_onu_port_is_not_an_identity() {
        let ports = BTreeMap::from([(19, "H3CT12345678".into())]);
        let data = [entry(19, false, 0), entry(8, false, 0)].concat();
        assert!(resolve_fdb(&data, &ports).is_empty());
    }
}
