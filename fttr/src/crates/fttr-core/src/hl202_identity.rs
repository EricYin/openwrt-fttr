//! Normalization of the HL202 command target identifier.
use std::io;

pub fn normalize_mac(value: &str) -> io::Result<String> {
    let mac = if value.len() == 17
        && value.split(':').count() == 6
        && value.split(':').all(|part| part.len() == 2)
    {
        value.replace(':', "")
    } else {
        value.to_string()
    };
    if mac.len() != 12 || !mac.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target must be the 12-digit br0 MAC (e.g. 1A2B3C4DA111), not the optical SN",
        ));
    }
    Ok(mac.to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::normalize_mac;

    #[test]
    fn accepts_only_unambiguous_mac_targets() {
        assert_eq!(normalize_mac("1a:2b:3c:4d:a1:11").unwrap(), "1A2B3C4DA111");
        assert_eq!(normalize_mac("1a2b3c4da111").unwrap(), "1A2B3C4DA111");
        assert!(normalize_mac("H3CT1A2B3C4D").is_err());
        assert!(normalize_mac("../1A2B3C4DA111").is_err());
    }
}
