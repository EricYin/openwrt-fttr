//! Independent SmartLink v2 subsystem (UDP 38000 discovery, framing, TSP RPC, and mutual TLS).
//!
//! Discovery capability masks `0x4`/`0x2`/`0x1` select TLS ports
//! `38443`/`38444`/`38445`. For K155 only `38445` (`0x1`, HiLink) is verified
//! in diagnostic runs; `38443` and `38444` remain unverified.
//! A valid discovery reply alone never establishes authentication or optical identity.

use std::io;

#[cfg(any(test, feature = "smartlink-diagnostics"))]
pub mod diagnostics;
pub mod discovery;
pub mod framing;
pub mod rpc;
#[cfg(any(feature = "smartlink", feature = "smartlink-diagnostics"))]
pub mod service;
pub mod session;
#[cfg(any(feature = "smartlink", feature = "smartlink-diagnostics"))]
pub mod tls;
pub mod transaction;
pub mod xml;

pub use discovery::*;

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
    crate::net_util::parse_mac(s).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))
}
