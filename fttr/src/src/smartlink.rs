//! Independent SmartLink v2 subsystem (UDP 38000 discovery, framing, TSP RPC, and mutual TLS).
//!
//! Discovery capability masks `0x4`/`0x2`/`0x1` select TLS ports
//! `38443`/`38444`/`38445`. For K155 only `38445` (`0x1`, HiLink) is verified
//! in diagnostic runs; `38443` and `38444` remain unverified.
//! A valid discovery reply alone never establishes authentication or optical identity.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

pub mod framing;
#[cfg(any(feature = "smartlink", feature = "smartlink-diagnostics"))]
pub mod service;
pub mod session;
#[cfg(any(feature = "smartlink", feature = "smartlink-diagnostics"))]
pub mod tls;

pub const DISCOVERY_PORT: u16 = 38000;
pub const VERIFIED_DISCOVERY_CAPABILITY: u32 = 0x1;
pub const VERIFIED_TLS_PORT: u16 = 38_445;

pub const DISCOVERY_REQUEST: [u8; 16] =
    [0x23, 0x03, 0x23, 0x20, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];

/// Compute standard IEEE CRC32 (matches V152 SmartLink device ID / descriptor hash).
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Parse a colon-separated 6-octet MAC address.
pub fn parse_mac(s: &str) -> io::Result<[u8; 6]> {
    let parts: Vec<_> = s.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid MAC"));
    }
    let mut mac = [0; 6];
    for (out, part) in mac.iter_mut().zip(parts) {
        *out = u8::from_str_radix(part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MAC"))?;
    }
    Ok(mac)
}

/// Source L2/L3 metadata of a received SmartLink discovery request; omits `Debug`
/// so identifiers are not printed into logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryPeer {
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub port: u16,
}

/// Parse an Ethernet/IPv4/UDP SmartLink discovery request frame, optionally
/// filtering to `expected_target`.
pub fn parse_discovery_frame(
    frame: &[u8],
    expected_target: Option<Ipv4Addr>,
) -> Option<DiscoveryPeer> {
    if frame.len() < 42 || frame[12..14] != [8, 0] || frame[14] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(frame[14] & 15) * 4;
    if ihl < 20 || frame.len() < 14 + ihl + 8 + 16 || frame[23] != 17 {
        return None;
    }
    // Ignore IPv4 fragments; validate IP and UDP lengths before parsing.
    let ip_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let frag = u16::from_be_bytes([frame[20], frame[21]]);
    let off = 14 + ihl;
    let udp_len = usize::from(u16::from_be_bytes([frame[off + 4], frame[off + 5]]));
    if frag & 0x3fff != 0
        || ip_len < ihl + udp_len
        || frame.len() < 14 + ip_len
        || udp_len != 24
        || frame[off + 2..off + 4] != DISCOVERY_PORT.to_be_bytes()
        || frame[off + 8..off + 24] != DISCOVERY_REQUEST
    {
        return None;
    }
    let ip = Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
    if let Some(target) = expected_target {
        if ip != target {
            return None;
        }
    }
    let mut mac = [0; 6];
    mac.copy_from_slice(&frame[6..12]);
    Some(DiscoveryPeer {
        mac,
        ip,
        port: u16::from_be_bytes([frame[off], frame[off + 1]]),
    })
}

/// Only fields whose offsets and representation were established are decoded.
/// The raw address descriptor, MAC, and device ID are intentionally not logged.
#[derive(Debug, PartialEq, Eq)]
pub struct DiscoveryResponse {
    pub descriptor_version: u32,
    pub capabilities: u32,
}

/// Build the HG response used by the SmartLink server. The caller must separately
/// authorize the discovery source and associate the eventual TLS peer.
pub fn hg_discovery_response(
    request: &[u8],
    address: Ipv4Addr,
    mac: [u8; 6],
    capabilities: u32,
) -> io::Result<[u8; 168]> {
    if request != DISCOVERY_REQUEST
        || address.is_unspecified()
        || address.is_multicast()
        || address.is_broadcast()
        || mac == [0; 6]
        || mac[0] & 1 != 0
        || capabilities == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid discovery request or HG identity",
        ));
    }
    let crc = crc32(&mac);
    let mut response = [0u8; 168];
    response[..16].copy_from_slice(&DISCOVERY_REQUEST);
    response[8..12].copy_from_slice(&2u32.to_le_bytes());
    response[12..16].copy_from_slice(&152u32.to_le_bytes());
    response[16..18].copy_from_slice(&2u16.to_le_bytes());
    response[18..20].copy_from_slice(&DISCOVERY_PORT.to_be_bytes());
    response[20..24].copy_from_slice(&address.octets());
    response[144..148].copy_from_slice(&crc.to_le_bytes());
    response[148..152].copy_from_slice(&1u32.to_le_bytes());
    response[152..158].copy_from_slice(&mac);
    response[160..164].copy_from_slice(&1u32.to_le_bytes());
    response[164..168].copy_from_slice(&capabilities.to_le_bytes());
    Ok(response)
}

pub fn parse_discovery_response(data: &[u8]) -> io::Result<DiscoveryResponse> {
    fn word(bytes: &[u8]) -> u32 {
        u32::from_le_bytes(bytes.try_into().unwrap())
    }
    if data.len() != 168
        || word(&data[0..4]) != 0x2023_0323
        || word(&data[8..12]) != 2
        || word(&data[12..16]) != 0x98
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid discovery response",
        ));
    }
    Ok(DiscoveryResponse {
        descriptor_version: word(&data[16 + 0x90..16 + 0x94]),
        capabilities: word(&data[164..168]),
    })
}

/// Send one unicast query and accept replies only from that address and port.
pub fn discover(target: Ipv4Addr, timeout: Duration) -> io::Result<DiscoveryResponse> {
    if target.is_unspecified()
        || target.is_multicast()
        || target.is_broadcast()
        || timeout.is_zero()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a unicast IPv4 target and nonzero timeout",
        ));
    }
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(SocketAddrV4::new(target, DISCOVERY_PORT))?;
    socket.set_read_timeout(Some(timeout))?;
    socket.send(&DISCOVERY_REQUEST)?;
    // One extra byte detects oversized datagrams instead of accepting truncation.
    let mut response = [0u8; 169];
    let len = socket.recv(&mut response)?;
    parse_discovery_response(&response[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_discovery_envelope_and_lengths() {
        let mut data = [0u8; 168];
        data[..16].copy_from_slice(&DISCOVERY_REQUEST);
        data[8..12].copy_from_slice(&2u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x98u32.to_le_bytes());
        data[160..164].copy_from_slice(&1u32.to_le_bytes());
        data[164..168].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            parse_discovery_response(&data).unwrap(),
            DiscoveryResponse {
                descriptor_version: 1,
                capabilities: 4
            }
        );
        assert!(parse_discovery_response(&data[..167]).is_err());
        let mut oversized = data.to_vec();
        oversized.push(0);
        assert!(parse_discovery_response(&oversized).is_err());
        data[8] = 1;
        assert!(parse_discovery_response(&data).is_err());
        data[8] = 2;
        data[0] ^= 1;
        assert!(parse_discovery_response(&data).is_err());
    }

    #[test]
    fn hg_response_encodes_identity_and_validates_input() {
        let mac = [0x02, 0, 0, 0, 0, 1];
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let response = hg_discovery_response(&DISCOVERY_REQUEST, address, mac, 1).unwrap();
        assert_eq!(&response[16..24], &[2, 0, 0x94, 0x70, 192, 0, 2, 1]);
        assert_eq!(&response[144..148], &0x8b0d_303eu32.to_le_bytes());
        assert_eq!(&response[152..158], &mac);
        assert_eq!(parse_discovery_response(&response).unwrap().capabilities, 1);
        assert!(hg_discovery_response(&DISCOVERY_REQUEST[..15], address, mac, 1).is_err());
        assert!(hg_discovery_response(&DISCOVERY_REQUEST, address, [0; 6], 1).is_err());
        assert!(hg_discovery_response(&DISCOVERY_REQUEST, address, mac, 0).is_err());
    }

    #[test]
    fn discovery_frame_extracts_peer_mac_ip_and_port() {
        let target = Ipv4Addr::new(192, 0, 2, 10);
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut frame = [0u8; 58];
        frame[6..12].copy_from_slice(&mac);
        frame[12..14].copy_from_slice(&[8, 0]);
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&44u16.to_be_bytes());
        frame[23] = 17;
        frame[26..30].copy_from_slice(&target.octets());
        frame[34..36].copy_from_slice(&1234u16.to_be_bytes());
        frame[36..38].copy_from_slice(&DISCOVERY_PORT.to_be_bytes());
        frame[38..40].copy_from_slice(&24u16.to_be_bytes());
        frame[42..58].copy_from_slice(&DISCOVERY_REQUEST);
        assert!(
            parse_discovery_frame(&frame, Some(target))
                == Some(DiscoveryPeer {
                    mac,
                    ip: target,
                    port: 1234,
                })
        );
        assert!(parse_discovery_frame(&frame, Some(Ipv4Addr::new(192, 0, 2, 11))).is_none());
        assert!(parse_discovery_frame(&frame[..57], Some(target)).is_none());
        frame[20] = 0x20;
        assert!(parse_discovery_frame(&frame, Some(target)).is_none());
        frame[20] = 0;
        frame[57] ^= 1;
        assert!(parse_discovery_frame(&frame, Some(target)).is_none());
    }
}
