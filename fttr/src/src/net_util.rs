//! Shared time, network identifier, and path validation primitives.

use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix timestamp in whole seconds.
pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Parse a colon-separated 6-octet hex MAC address (`aa:bb:cc:dd:ee:ff`).
pub(crate) fn parse_mac(raw: &str) -> Result<[u8; 6], &'static str> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return Err("invalid MAC");
    }
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16).map_err(|_| "invalid MAC")?;
    }
    Ok(mac)
}

/// Return true if `mac` is non-zero and unicast (LSB of first octet is 0).
pub(crate) fn is_unicast_mac(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}

/// Parse a colon-separated 6-octet hex MAC address and require it to be unicast.
pub(crate) fn parse_unicast_mac(raw: &str) -> Result<[u8; 6], &'static str> {
    let mac = parse_mac(raw)?;
    if !is_unicast_mac(mac) {
        return Err("MAC address must be a valid unicast address");
    }
    Ok(mac)
}

/// Return true if `ip` is a valid unicast IPv4 address (not unspecified, multicast, or broadcast).
pub(crate) fn is_unicast_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}

/// Return true if `name` is a valid Linux interface name (1..=15 ASCII `[A-Za-z0-9_.-]`).
pub(crate) fn is_valid_iface_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 15
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Return true if `raw` is a clean absolute Unix path without `..`, `\`, whitespace, or control bytes.
pub(crate) fn is_valid_abs_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.starts_with('/')
        && !trimmed.contains("..")
        && !trimmed.contains('\\')
        && !trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_macs() {
        assert_eq!(
            parse_mac("02:ab:cd:ef:01:23"),
            Ok([0x02, 0xab, 0xcd, 0xef, 0x01, 0x23])
        );
        assert!(parse_mac("02:ab:cd:ef:01").is_err());
        assert!(parse_mac("02:ab:cd:ef:01:234").is_err());
        assert!(parse_mac("02:ab:cd:ef:01:zz").is_err());

        assert!(is_unicast_mac([0x02, 0, 0, 0, 0, 1]));
        assert!(!is_unicast_mac([0; 6]));
        assert!(!is_unicast_mac([0x01, 0, 0, 0, 0, 1]));
        assert!(parse_unicast_mac("00:00:00:00:00:00").is_err());
        assert!(parse_unicast_mac("01:00:5e:00:00:01").is_err());
        assert!(parse_unicast_mac("02:aa:bb:cc:dd:ee").is_ok());
    }

    #[test]
    fn validates_ipv4_iface_and_paths() {
        assert!(is_unicast_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_unicast_ipv4(Ipv4Addr::UNSPECIFIED));
        assert!(!is_unicast_ipv4(Ipv4Addr::BROADCAST));
        assert!(!is_unicast_ipv4(Ipv4Addr::new(224, 0, 0, 1)));

        assert!(is_valid_iface_name("br-lan"));
        assert!(is_valid_iface_name("eth0.100"));
        assert!(!is_valid_iface_name(""));
        assert!(!is_valid_iface_name("0123456789abcdef"));
        assert!(!is_valid_iface_name("br lan"));

        assert!(is_valid_abs_path("/etc/fttr/smartlink/cert.der"));
        assert!(!is_valid_abs_path(""));
        assert!(!is_valid_abs_path("relative/path"));
        assert!(!is_valid_abs_path("/etc/../secret"));
        assert!(!is_valid_abs_path("/etc/with\\slash"));
        assert!(!is_valid_abs_path("/etc/with space"));
    }
}
